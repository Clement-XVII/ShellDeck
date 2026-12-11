//! Presse-papiers du faux serveur : affiche le texte reçu (« CLIP "…" »), récupère les fichiers
//! proposés par le client (« DIR "…" », « FILE "…" taille "contenu" ») et propose du texte au
//! client sur commande (« COPY texte » sur l'entrée standard).
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use ironrdp_cliprdr::backend::{ClipboardMessage, CliprdrBackend, CliprdrBackendFactory};
use ironrdp_cliprdr::pdu::{
    ClipboardFileAttributes, ClipboardFormat, ClipboardFormatId, ClipboardFormatName, ClipboardGeneralCapabilityFlags,
    FileContentsFlags, FileContentsRequest, FileContentsResponse, FileDescriptor, FormatDataRequest, FormatDataResponse,
    LockDataId, OwnedFormatDataResponse,
};
use ironrdp_server::{CliprdrServerFactory, ServerEvent, ServerEventSender};
use tokio::sync::mpsc::UnboundedSender;

/// Taille des plages demandées : petite, pour exercer plusieurs requêtes par fichier.
const CHUNK: u32 = 4;

#[derive(Default, Debug)]
pub struct State {
    sender: Option<UnboundedSender<ServerEvent>>,
    /// Texte proposé au client.
    text: Option<String>,
}

pub type Shared = Arc<Mutex<State>>;

pub fn send(shared: &Shared, m: ClipboardMessage) {
    if let Some(s) = &shared.lock().unwrap().sender {
        let _ = s.send(ServerEvent::Clipboard(m));
    }
}

/// Commande « COPY texte » : le serveur annonce du texte.
pub fn copy(shared: &Shared, text: String) {
    shared.lock().unwrap().text = Some(text);
    send(shared, ClipboardMessage::SendInitiateCopy(vec![ClipboardFormat::new(ClipboardFormatId::CF_UNICODETEXT)]));
}

pub struct Factory(pub Shared);

impl CliprdrBackendFactory for Factory {
    fn build_cliprdr_backend(&self) -> Box<dyn CliprdrBackend> {
        Box::new(Backend { shared: self.0.clone(), files: Vec::new(), streams: HashMap::new(), next_stream: 1, pending_files: false })
    }
}
impl ServerEventSender for Factory {
    fn set_sender(&mut self, sender: UnboundedSender<ServerEvent>) {
        self.0.lock().unwrap().sender = Some(sender);
    }
}
impl CliprdrServerFactory for Factory {}

#[derive(Debug)]
struct Backend {
    shared: Shared,
    /// Fichiers reçus : descripteur et contenu accumulé.
    files: Vec<(FileDescriptor, Vec<u8>)>,
    /// streamId → (index, requête de taille ?).
    streams: HashMap<u32, (usize, bool)>,
    next_stream: u32,
    /// Prochaine réponse de données = liste de fichiers.
    pending_files: bool,
}

ironrdp_core::impl_as_any!(Backend);

fn wire(f: &FileDescriptor) -> String {
    match &f.relative_path {
        Some(p) if !p.is_empty() => format!("{p}\\{}", f.name),
        _ => f.name.clone(),
    }
}

impl Backend {
    fn request(&mut self, index: usize, flags: FileContentsFlags, position: u64, requested_size: u32) {
        let stream_id = self.next_stream;
        self.next_stream += 1;
        self.streams.insert(stream_id, (index, flags.contains(FileContentsFlags::SIZE)));
        let req = FileContentsRequest { stream_id, index: index as i32, flags, position, requested_size, data_id: None };
        send(&self.shared, ClipboardMessage::SendFileContentsRequest(req));
    }
}

impl CliprdrBackend for Backend {
    fn temporary_directory(&self) -> &str {
        ""
    }
    fn client_capabilities(&self) -> ClipboardGeneralCapabilityFlags {
        ClipboardGeneralCapabilityFlags::USE_LONG_FORMAT_NAMES
            | ClipboardGeneralCapabilityFlags::STREAM_FILECLIP_ENABLED
            | ClipboardGeneralCapabilityFlags::FILECLIP_NO_FILE_PATHS
            | ClipboardGeneralCapabilityFlags::HUGE_FILE_SUPPORT_ENABLED
            | ClipboardGeneralCapabilityFlags::CAN_LOCK_CLIPDATA
    }
    fn on_ready(&mut self) {}
    fn on_request_format_list(&mut self) {}
    fn on_process_negotiated_capabilities(&mut self, _c: ClipboardGeneralCapabilityFlags) {}

    fn on_remote_copy(&mut self, formats: &[ClipboardFormat]) {
        let files = formats.iter().find(|f| f.name.as_ref().is_some_and(|n| n.value() == ClipboardFormatName::FILE_LIST.value()));
        if let Some(f) = files {
            self.pending_files = true;
            send(&self.shared, ClipboardMessage::SendInitiatePaste(f.id));
        } else if formats.iter().any(|f| f.id == ClipboardFormatId::CF_UNICODETEXT) {
            send(&self.shared, ClipboardMessage::SendInitiatePaste(ClipboardFormatId::CF_UNICODETEXT));
        }
    }

    fn on_format_data_request(&mut self, request: FormatDataRequest) {
        let text = self.shared.lock().unwrap().text.clone();
        let resp = match text {
            Some(t) if request.format == ClipboardFormatId::CF_UNICODETEXT => OwnedFormatDataResponse::new_unicode_string(&t),
            _ => OwnedFormatDataResponse::new_error(),
        };
        send(&self.shared, ClipboardMessage::SendFormatData(resp));
    }

    fn on_format_data_response(&mut self, response: FormatDataResponse<'_>) {
        if self.pending_files {
            self.pending_files = false;
            println!("FILELIST ERROR");
            return;
        }
        match response.to_unicode_string() {
            Ok(t) if !response.is_error() => println!("CLIP {t:?}"),
            _ => println!("CLIP ERROR"),
        }
    }

    fn on_remote_file_list(&mut self, files: &[FileDescriptor], _clip_data_id: Option<u32>) {
        self.pending_files = false;
        println!("FILES {}", files.len());
        self.files = files.iter().map(|f| (f.clone(), Vec::new())).collect();
        for (i, f) in files.iter().enumerate() {
            if f.attributes.is_some_and(|a| a.contains(ClipboardFileAttributes::DIRECTORY)) {
                println!("DIR {:?}", wire(f));
            } else {
                self.request(i, FileContentsFlags::SIZE, 0, 8);
            }
        }
    }

    fn on_file_contents_request(&mut self, _request: FileContentsRequest) {}

    fn on_file_contents_response(&mut self, response: FileContentsResponse<'_>) {
        let Some((idx, is_size)) = self.streams.remove(&response.stream_id()) else { return };
        if response.is_error() {
            println!("FILE ERROR {idx}");
            return;
        }
        let (desc, data) = &mut self.files[idx];
        let size = if is_size {
            let s = response.data_as_size().unwrap();
            assert_eq!(Some(s), desc.file_size, "taille annoncée ≠ taille servie");
            s
        } else {
            data.extend_from_slice(response.data());
            desc.file_size.unwrap_or(0)
        };
        let have = data.len() as u64;
        if have >= size {
            println!("FILE {:?} {size} {:?}", wire(desc), String::from_utf8_lossy(data));
        } else {
            // IronRDP refuse une plage dépassant la taille annoncée.
            let n = u32::try_from(size - have).unwrap_or(CHUNK).min(CHUNK);
            self.request(idx, FileContentsFlags::RANGE, have, n);
        }
    }

    fn on_lock(&mut self, _data_id: LockDataId) {}
    fn on_unlock(&mut self, _data_id: LockDataId) {}
}
