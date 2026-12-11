//! Presse-papiers RDP (canal statique CLIPRDR, MS-RDPECLIP).
//!
//! - Texte dans les deux sens (CF_UNICODETEXT, repli CF_TEXT pour la réception).
//! - Fichiers du poste vers le serveur : liste FileGroupDescriptorW puis requêtes FILECONTENTS
//!   (taille / plages) servies en lisant les fichiers locaux par morceaux.
//!
//! Le processus n'accède jamais au presse-papiers du système : l'application lui transmet le
//! contenu local (commandes `clipText` / `clipFiles`) et reçoit le contenu distant (`clipText`).

use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, UNIX_EPOCH};

use ironrdp_cliprdr::backend::CliprdrBackend;
use ironrdp_cliprdr::pdu::{
    ClipboardFileAttributes, ClipboardFormat, ClipboardFormatId, ClipboardGeneralCapabilityFlags, FileContentsFlags,
    FileContentsRequest, FileContentsResponse, FileDescriptor, FormatDataRequest, FormatDataResponse, LockDataId,
    OwnedFormatDataResponse,
};
use ironrdp_cliprdr::{CliprdrClient, CliprdrSvcMessages};
use ironrdp_pdu::PduResult;
use ironrdp_session::ActiveStage;

use crate::Event;

/// Nombre maximal d'éléments (fichiers + dossiers) d'une copie de fichiers.
pub const MAX_FILES: usize = 10_000;
/// Taille maximale d'une plage servie en une réponse (protection mémoire).
const MAX_CHUNK: usize = 32 << 20;
/// cFileName : 260 unités UTF-16, zéro final compris.
const MAX_WIRE_NAME: usize = 259;
/// Intervalle minimal entre deux événements de progression.
const PROGRESS_EVERY: Duration = Duration::from_millis(200);
const MAX_LOCKS: usize = 128;

/// Capacités annoncées : transfert de fichiers par flux, sans chemins absolus, fichiers > 4 Go,
/// verrouillage des données (requis par l'Explorateur pour coller une liste de fichiers).
pub fn client_flags() -> ClipboardGeneralCapabilityFlags {
    ClipboardGeneralCapabilityFlags::USE_LONG_FORMAT_NAMES
        | ClipboardGeneralCapabilityFlags::STREAM_FILECLIP_ENABLED
        | ClipboardGeneralCapabilityFlags::FILECLIP_NO_FILE_PATHS
        | ClipboardGeneralCapabilityFlags::HUGE_FILE_SUPPORT_ENABLED
        | ClipboardGeneralCapabilityFlags::CAN_LOCK_CLIPDATA
}

// ---------------------------------------------------------------------------------------------
// Liste de fichiers locale
// ---------------------------------------------------------------------------------------------

/// Élément d'une copie de fichiers (fichier ou dossier).
#[derive(Debug)]
pub struct Entry {
    pub path: PathBuf,
    pub desc: FileDescriptor,
    pub is_dir: bool,
    pub size: u64,
}

impl Entry {
    /// Nom transmis au serveur (chemin relatif, séparateur `\`).
    pub fn wire_name(&self) -> String {
        match &self.desc.relative_path {
            Some(p) if !p.is_empty() => format!("{p}\\{}", self.desc.name),
            _ => self.desc.name.clone(),
        }
    }
}

#[derive(Debug, Default)]
pub struct FileSet {
    pub entries: Vec<Entry>,
    /// Éléments ignorés (nom invalide pour Windows ou chemin trop long, illisibles).
    pub skipped: usize,
}

impl FileSet {
    pub fn total_bytes(&self) -> u64 {
        self.entries.iter().filter(|e| !e.is_dir).map(|e| e.size).sum()
    }
}

/// Nom acceptable comme composant de chemin Windows (et non filtré par IronRDP, ce qui
/// décalerait les index des requêtes FILECONTENTS).
fn valid_component(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.chars().any(|c| c < ' ' || matches!(c, '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|'))
}

fn filetime(m: &std::fs::Metadata) -> Option<u64> {
    let d = m.modified().ok()?.duration_since(UNIX_EPOCH).ok()?;
    Some(d.as_secs().checked_mul(10_000_000)? + u64::from(d.subsec_nanos() / 100) + 116_444_736_000_000_000)
}

/// Construit la liste de fichiers (dossiers parcourus récursivement, ordre préfixe : un dossier
/// précède son contenu). Erreur si plus de `limit` éléments ou si un chemin donné est illisible.
pub fn build_file_set(paths: &[String], limit: usize) -> Result<FileSet, String> {
    let mut set = FileSet::default();
    for p in paths {
        let path = PathBuf::from(p);
        let meta = std::fs::metadata(&path).map_err(|e| format!("{p} : {e}"))?;
        let Some(name) = path.file_name().map(|n| n.to_string_lossy().into_owned()) else {
            set.skipped += 1;
            continue;
        };
        add(&mut set, &path, &meta, name, None, limit)?;
    }
    Ok(set)
}

fn add(set: &mut FileSet, path: &Path, meta: &std::fs::Metadata, name: String, rel: Option<&str>, limit: usize) -> Result<(), String> {
    let wire_len = rel.map_or(0, |r| r.encode_utf16().count() + 1) + name.encode_utf16().count();
    if !valid_component(&name) || wire_len > MAX_WIRE_NAME {
        set.skipped += 1;
        return Ok(());
    }
    if set.entries.len() >= limit {
        return Err(format!("trop de fichiers (plus de {limit})"));
    }
    let is_dir = meta.is_dir();
    let size = if is_dir { 0 } else { meta.len() };
    let mut attrs = if is_dir { ClipboardFileAttributes::DIRECTORY } else { ClipboardFileAttributes::ARCHIVE };
    if meta.permissions().readonly() && !is_dir {
        attrs |= ClipboardFileAttributes::READONLY;
    }
    let mut desc = FileDescriptor::new(name.clone()).with_attributes(attrs).with_file_size(size);
    if let Some(t) = filetime(meta) {
        desc = desc.with_last_write_time(t);
    }
    if let Some(r) = rel {
        desc = desc.with_relative_path(r);
    }
    set.entries.push(Entry { path: path.to_path_buf(), desc, is_dir, size });
    if is_dir {
        let child_rel = match rel {
            Some(r) => format!("{r}\\{name}"),
            None => name,
        };
        let mut children: Vec<_> = match std::fs::read_dir(path) {
            Ok(rd) => rd.filter_map(Result::ok).collect(),
            Err(_) => {
                set.skipped += 1;
                return Ok(());
            }
        };
        children.sort_by_key(|c| c.file_name());
        for c in children {
            let cp = c.path();
            match std::fs::metadata(&cp) {
                Ok(m) => add(set, &cp, &m, c.file_name().to_string_lossy().into_owned(), Some(&child_rel), limit)?,
                Err(_) => set.skipped += 1,
            }
        }
    }
    Ok(())
}

/// Répond à une requête FILECONTENTS (taille ou plage) en lisant le fichier local.
/// Renvoie aussi, pour une plage servie, (index, fin de la plage) pour la progression.
pub fn serve(set: &FileSet, req: &FileContentsRequest, cache: &mut Option<(PathBuf, File)>) -> (FileContentsResponse<'static>, Option<(usize, u64)>) {
    let err = || (FileContentsResponse::new_error(req.stream_id), None);
    let Some((idx, entry)) = usize::try_from(req.index).ok().and_then(|i| set.entries.get(i).map(|e| (i, e))) else {
        return err();
    };
    if entry.is_dir {
        return err();
    }
    if req.flags.contains(FileContentsFlags::SIZE) {
        let size = std::fs::metadata(&entry.path).map(|m| m.len()).unwrap_or(entry.size);
        return (FileContentsResponse::new_size_response(req.stream_id, size), None);
    }
    if !req.flags.contains(FileContentsFlags::RANGE) {
        return err();
    }
    if cache.as_ref().is_none_or(|(p, _)| p != &entry.path) {
        match File::open(&entry.path) {
            Ok(f) => *cache = Some((entry.path.clone(), f)),
            Err(_) => {
                *cache = None;
                return err();
            }
        }
    }
    let Some((_, file)) = cache.as_mut() else { return err() };
    if file.seek(SeekFrom::Start(req.position)).is_err() {
        *cache = None;
        return err();
    }
    let want = usize::try_from(req.requested_size).unwrap_or(MAX_CHUNK).min(MAX_CHUNK);
    let mut buf = Vec::with_capacity(want);
    if file.by_ref().take(want as u64).read_to_end(&mut buf).is_err() {
        *cache = None;
        return err();
    }
    let end = req.position + buf.len() as u64;
    (FileContentsResponse::new_data_response(req.stream_id, buf), Some((idx, end)))
}

// ---------------------------------------------------------------------------------------------
// Backend IronRDP : les rappels (synchrones, pendant le traitement des PDU) sont mis en file et
// traités ensuite par `ClipCtl::pump`, qui a accès à l'`ActiveStage`.
// ---------------------------------------------------------------------------------------------

#[derive(Debug)]
enum BackendEvent {
    RequestFormatList,
    Ready,
    /// Le serveur a un nouveau contenu ; format texte proposé, s'il y en a un.
    RemoteCopy(Option<ClipboardFormatId>),
    FormatDataRequest(ClipboardFormatId),
    FormatDataResponse { ok: bool, data: Vec<u8> },
    FileContents(FileContentsRequest, Option<Arc<FileSet>>),
}

#[derive(Debug, Default)]
pub struct Backend {
    events: Vec<BackendEvent>,
    /// Liste de fichiers actuellement proposée au serveur.
    files: Option<Arc<FileSet>>,
    /// Instantanés des listes verrouillées par le serveur (clipDataId).
    locks: HashMap<u32, Option<Arc<FileSet>>>,
}

ironrdp_core::impl_as_any!(Backend);

impl CliprdrBackend for Backend {
    fn temporary_directory(&self) -> &str {
        ""
    }

    fn client_capabilities(&self) -> ClipboardGeneralCapabilityFlags {
        client_flags()
    }

    fn on_ready(&mut self) {
        self.events.push(BackendEvent::Ready);
    }

    fn on_request_format_list(&mut self) {
        self.events.push(BackendEvent::RequestFormatList);
    }

    fn on_process_negotiated_capabilities(&mut self, _capabilities: ClipboardGeneralCapabilityFlags) {}

    fn on_remote_copy(&mut self, available_formats: &[ClipboardFormat]) {
        let has = |id| available_formats.iter().any(|f| f.id == id);
        let text = [ClipboardFormatId::CF_UNICODETEXT, ClipboardFormatId::CF_TEXT].into_iter().find(|&id| has(id));
        self.events.push(BackendEvent::RemoteCopy(text));
    }

    fn on_format_data_request(&mut self, request: FormatDataRequest) {
        self.events.push(BackendEvent::FormatDataRequest(request.format));
    }

    fn on_format_data_response(&mut self, response: FormatDataResponse<'_>) {
        self.events.push(BackendEvent::FormatDataResponse { ok: !response.is_error(), data: response.data().to_vec() });
    }

    fn on_file_contents_request(&mut self, request: FileContentsRequest) {
        let set = match request.data_id.and_then(|id| self.locks.get(&id)) {
            Some(Some(locked)) => Some(locked.clone()),
            _ => self.files.clone(),
        };
        self.events.push(BackendEvent::FileContents(request, set));
    }

    fn on_file_contents_response(&mut self, _response: FileContentsResponse<'_>) {}

    fn on_lock(&mut self, data_id: LockDataId) {
        if self.locks.len() < MAX_LOCKS {
            self.locks.insert(data_id.0, self.files.clone());
        }
    }

    fn on_unlock(&mut self, data_id: LockDataId) {
        self.locks.remove(&data_id.0);
    }
}

// ---------------------------------------------------------------------------------------------
// Contrôleur
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Origin {
    Local,
    Remote,
}

enum Local {
    Text(String),
    Files(Arc<FileSet>),
}

struct Progress {
    set: Arc<FileSet>,
    served: Vec<u64>,
    done_bytes: u64,
    total: u64,
    finished: bool,
    last_emit: Option<(Instant, usize)>,
}

impl Progress {
    fn new(set: Arc<FileSet>) -> Self {
        let total = set.total_bytes();
        Self { served: vec![0; set.entries.len()], set, done_bytes: 0, total, finished: false, last_emit: None }
    }

    fn record(&mut self, idx: usize, end: u64, events: &mut Vec<Event>) {
        let Some(entry) = self.set.entries.get(idx) else { return };
        let end = end.min(entry.size);
        let prev = self.served[idx];
        if end > prev {
            self.served[idx] = end;
            self.done_bytes += end - prev;
        }
        let complete = self.served[idx] >= entry.size;
        let due = match self.last_emit {
            None => true,
            Some((t, last_idx)) => last_idx != idx || t.elapsed() >= PROGRESS_EVERY,
        };
        if end > prev && (due || complete) {
            self.last_emit = Some((Instant::now(), idx));
            events.push(Event::FileProgress { name: entry.wire_name(), done: self.served[idx], total: entry.size });
        }
        self.check_done(events);
    }

    fn check_done(&mut self, events: &mut Vec<Event>) {
        if !self.finished && self.done_bytes >= self.total {
            self.finished = true;
            events.push(Event::ClipFilesDone);
        }
    }
}

/// Résultat d'une opération : trames à écrire vers le serveur, événements pour l'application.
#[derive(Default)]
pub struct Output {
    pub frames: Vec<Vec<u8>>,
    pub events: Vec<Event>,
}

#[derive(Default)]
pub struct ClipCtl {
    /// Contenu local reçu avant que le canal soit prêt.
    pending: Option<Local>,
    /// Dernier texte connu du presse-papiers local, et qui l'a fourni (anti-boucle).
    known: Option<(String, Origin)>,
    /// Texte proposé au serveur (servi à ses demandes).
    advertised_text: Option<String>,
    /// Texte distant annoncé avant que le canal soit prêt.
    remote_wanted: Option<ClipboardFormatId>,
    /// Formats demandés au serveur, dans l'ordre (les réponses arrivent dans le même ordre).
    requested: VecDeque<ClipboardFormatId>,
    progress: Option<Progress>,
    open: Option<(PathBuf, File)>,
    ready: bool,
}

fn cliprdr(stage: &mut ActiveStage) -> Option<&mut CliprdrClient> {
    stage.get_svc_processor_mut::<CliprdrClient>()
}

fn backend(stage: &mut ActiveStage) -> Option<&mut Backend> {
    cliprdr(stage)?.downcast_backend_mut::<Backend>()
}

fn send(stage: &ActiveStage, msgs: PduResult<CliprdrSvcMessages<ironrdp_cliprdr::Client>>, out: &mut Output) -> bool {
    match msgs.map_err(|e| e.to_string()).and_then(|m| stage.process_svc_processor_messages(m).map_err(|e| e.to_string())) {
        Ok(f) => {
            if !f.is_empty() {
                out.frames.push(f);
            }
            true
        }
        Err(e) => {
            tracing::warn!("presse-papiers : {e}");
            false
        }
    }
}

/// Fins de ligne Windows (les applications Windows anciennes n'acceptent pas `\n` seul).
fn to_crlf(s: &str) -> String {
    let mut r = String::with_capacity(s.len());
    let mut prev = '\0';
    for c in s.chars() {
        if c == '\n' && prev != '\r' {
            r.push('\r');
        }
        r.push(c);
        prev = c;
    }
    r
}

/// Décode un CF_UNICODETEXT (UTF-16LE) ou CF_TEXT jusqu'au premier zéro.
fn decode_text(format: ClipboardFormatId, data: &[u8]) -> String {
    if format == ClipboardFormatId::CF_UNICODETEXT {
        let units: Vec<u16> = data.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).take_while(|&u| u != 0).collect();
        String::from_utf16_lossy(&units)
    } else {
        let end = data.iter().position(|&b| b == 0).unwrap_or(data.len());
        String::from_utf8_lossy(&data[..end]).into_owned()
    }
}

fn same_text(a: &str, b: &str) -> bool {
    a == b || to_crlf(a) == to_crlf(b)
}

impl ClipCtl {
    /// Commande `clipText` : le presse-papiers local contient ce texte.
    pub fn local_text(&mut self, stage: &mut ActiveStage, text: String) -> Output {
        let mut out = Output::default();
        if matches!(&self.known, Some((t, Origin::Remote)) if same_text(t, &text)) {
            // Écho par l'application du texte reçu du serveur : il l'a déjà.
            return out;
        }
        self.known = Some((text.clone(), Origin::Local));
        if self.ready {
            self.advertise_text(stage, text, &mut out);
        } else {
            self.pending = Some(Local::Text(text));
        }
        out
    }

    /// Liste de fichiers locale prête (commande `clipFiles`, parcours terminé).
    pub fn local_files(&mut self, stage: &mut ActiveStage, set: FileSet) -> Output {
        let mut out = Output::default();
        self.known = None;
        let set = Arc::new(set);
        if self.ready {
            self.advertise_files(stage, set, &mut out);
        } else {
            self.pending = Some(Local::Files(set));
        }
        out
    }

    /// À appeler périodiquement (expiration des verrous).
    pub fn tick(&mut self, stage: &mut ActiveStage) -> Output {
        let mut out = Output::default();
        if let Some(c) = cliprdr(stage) {
            let msgs = c.drive_timeouts();
            send(stage, msgs, &mut out);
        }
        self.pump_into(stage, &mut out);
        out
    }

    /// Traite les rappels du backend survenus pendant `ActiveStage::process`.
    pub fn pump(&mut self, stage: &mut ActiveStage) -> Output {
        let mut out = Output::default();
        self.pump_into(stage, &mut out);
        out
    }

    fn pump_into(&mut self, stage: &mut ActiveStage, out: &mut Output) {
        loop {
            let Some(b) = backend(stage) else { return };
            let events = std::mem::take(&mut b.events);
            if events.is_empty() {
                return;
            }
            for ev in events {
                self.handle(stage, ev, out);
            }
        }
    }

    fn handle(&mut self, stage: &mut ActiveStage, ev: BackendEvent, out: &mut Output) {
        match ev {
            BackendEvent::RequestFormatList => {
                // Liste initiale (envoyée avec les capacités) : vide, le contenu local en attente
                // est proposé une fois le canal prêt.
                if let Some(c) = cliprdr(stage) {
                    let msgs = c.initiate_copy(&[]);
                    send(stage, msgs, out);
                }
            }
            BackendEvent::Ready => {
                self.ready = true;
                match self.pending.take() {
                    Some(Local::Text(t)) => self.advertise_text(stage, t, out),
                    Some(Local::Files(s)) => self.advertise_files(stage, s, out),
                    None => {}
                }
                if let Some(f) = self.remote_wanted.take() {
                    self.paste(stage, f, out);
                }
            }
            BackendEvent::RemoteCopy(Some(f)) => {
                if self.ready {
                    self.paste(stage, f, out);
                } else {
                    self.remote_wanted = Some(f);
                }
            }
            BackendEvent::RemoteCopy(None) => self.remote_wanted = None,
            BackendEvent::FormatDataRequest(f) => {
                let resp = match &self.advertised_text {
                    Some(t) if f == ClipboardFormatId::CF_UNICODETEXT => OwnedFormatDataResponse::new_unicode_string(&to_crlf(t)),
                    _ => OwnedFormatDataResponse::new_error(),
                };
                if let Some(c) = cliprdr(stage) {
                    let msgs = c.submit_format_data(resp);
                    send(stage, msgs, out);
                }
            }
            BackendEvent::FormatDataResponse { ok, data } => {
                let Some(f) = self.requested.pop_front() else { return };
                if !ok {
                    return;
                }
                let text = decode_text(f, &data);
                if matches!(&self.known, Some((t, _)) if same_text(t, &text)) {
                    return;
                }
                self.known = Some((text.clone(), Origin::Remote));
                out.events.push(Event::ClipText { text });
            }
            BackendEvent::FileContents(req, set) => {
                let (resp, range) = match &set {
                    Some(s) => serve(s, &req, &mut self.open),
                    None => (FileContentsResponse::new_error(req.stream_id), None),
                };
                if let Some(c) = cliprdr(stage) {
                    let msgs = c.submit_file_contents(resp);
                    send(stage, msgs, out);
                }
                if let (Some(s), Some(p)) = (&set, self.progress.as_mut()) {
                    if Arc::ptr_eq(s, &p.set) {
                        match range {
                            Some((idx, end)) => p.record(idx, end, &mut out.events),
                            None => p.check_done(&mut out.events),
                        }
                    }
                }
            }
        }
    }

    fn paste(&mut self, stage: &mut ActiveStage, f: ClipboardFormatId, out: &mut Output) {
        if let Some(c) = cliprdr(stage) {
            let msgs = c.initiate_paste(f);
            if send(stage, msgs, out) {
                self.requested.push_back(f);
            }
        }
    }

    fn advertise_text(&mut self, stage: &mut ActiveStage, text: String, out: &mut Output) {
        if let Some(b) = backend(stage) {
            b.files = None;
        }
        self.progress = None;
        self.open = None;
        self.advertised_text = Some(text);
        if let Some(c) = cliprdr(stage) {
            let msgs = c.initiate_copy(&[ClipboardFormat::new(ClipboardFormatId::CF_UNICODETEXT)]);
            send(stage, msgs, out);
        }
    }

    fn advertise_files(&mut self, stage: &mut ActiveStage, set: Arc<FileSet>, out: &mut Output) {
        self.advertised_text = None;
        self.open = None;
        let Some(c) = cliprdr(stage) else { return };
        let descs: Vec<FileDescriptor> = set.entries.iter().map(|e| e.desc.clone()).collect();
        match c.initiate_file_copy(descs) {
            Ok(msgs) => {
                if let Some(b) = c.downcast_backend_mut::<Backend>() {
                    b.files = Some(set.clone());
                }
                send(stage, Ok(msgs), out);
                self.progress = Some(Progress::new(set));
            }
            Err(e) => {
                self.progress = None;
                if let Some(b) = c.downcast_backend_mut::<Backend>() {
                    b.files = None;
                }
                out.events.push(Event::Warning { message: format!("copie de fichiers refusée par le serveur : {e}") });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ironrdp_cliprdr::pdu::PackedFileList;

    fn tmpdir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("shelldeck-rdp-test-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn req(index: i32, flags: FileContentsFlags, position: u64, requested_size: u32) -> FileContentsRequest {
        FileContentsRequest { stream_id: 7, index, flags, position, requested_size, data_id: None }
    }

    #[test]
    fn file_set_preserves_relative_paths_and_order() {
        let d = tmpdir("tree");
        std::fs::write(d.join("a.txt"), b"hello").unwrap();
        std::fs::create_dir_all(d.join("dir/sub")).unwrap();
        std::fs::write(d.join("dir/sub/b.txt"), b"0123456789").unwrap();
        std::fs::write(d.join("dir/c.txt"), b"").unwrap();
        let paths = [d.join("a.txt"), d.join("dir")].map(|p| p.to_string_lossy().into_owned());
        let set = build_file_set(&paths, MAX_FILES).unwrap();
        let names: Vec<String> = set.entries.iter().map(Entry::wire_name).collect();
        assert_eq!(names, ["a.txt", "dir", "dir\\c.txt", "dir\\sub", "dir\\sub\\b.txt"]);
        let dirs: Vec<bool> = set.entries.iter().map(|e| e.is_dir).collect();
        assert_eq!(dirs, [false, true, false, true, false]);
        assert_eq!(set.total_bytes(), 15);
        assert_eq!(set.skipped, 0);
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn file_set_limit() {
        let d = tmpdir("limit");
        for i in 0..4 {
            std::fs::write(d.join(format!("{i}.txt")), b"x").unwrap();
        }
        let p = [d.to_string_lossy().into_owned()];
        assert!(build_file_set(&p, 5).is_ok()); // dossier + 4 fichiers
        assert!(build_file_set(&p, 4).unwrap_err().contains("trop de fichiers"));
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn missing_path_is_an_error() {
        assert!(build_file_set(&["/nonexistent/shelldeck/zzz".into()], MAX_FILES).is_err());
    }

    /// Encodage CLIPRDR_FILELIST : nombre, puis descripteurs de 592 octets.
    #[test]
    fn file_group_descriptor_encoding() {
        let big = (5u64 << 32) + 7; // > 4 Gio : nécessite nFileSizeHigh
        let list = PackedFileList {
            files: vec![
                FileDescriptor::new("folder").with_attributes(ClipboardFileAttributes::DIRECTORY).with_file_size(0),
                FileDescriptor::new("big.bin")
                    .with_attributes(ClipboardFileAttributes::ARCHIVE)
                    .with_file_size(big)
                    .with_relative_path("folder\\sub"),
            ],
        };
        let resp = OwnedFormatDataResponse::new_file_list(&list).unwrap();
        let b = resp.data();
        assert_eq!(b.len(), 4 + 2 * 592);
        assert_eq!(u32::from_le_bytes(b[0..4].try_into().unwrap()), 2);
        let d = |i: usize| &b[4 + i * 592..4 + (i + 1) * 592];
        let u32_at = |s: &[u8], o: usize| u32::from_le_bytes(s[o..o + 4].try_into().unwrap());
        let name = |s: &[u8]| {
            let u: Vec<u16> = s[72..72 + 520].as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).take_while(|&c| c != 0).collect();
            String::from_utf16(&u).unwrap()
        };
        // dwFlags : FD_ATTRIBUTES | FD_FILESIZE.
        assert_eq!(u32_at(d(0), 0) & 0x44, 0x44);
        assert_eq!(u32_at(d(0), 36) & 0x10, 0x10, "FILE_ATTRIBUTE_DIRECTORY");
        assert_eq!(name(d(0)), "folder");
        assert_eq!(u32_at(d(1), 36) & 0x10, 0);
        assert_eq!((u32_at(d(1), 64), u32_at(d(1), 68)), (5, 7), "taille 64 bits : high puis low");
        assert_eq!(name(d(1)), "folder\\sub\\big.bin");
        // Relecture.
        let back = resp.to_file_list().unwrap();
        assert_eq!(back.files[1].file_size, Some(big));
    }

    #[test]
    fn serves_sizes_and_ranges() {
        let d = tmpdir("serve");
        std::fs::write(d.join("f.bin"), (0u8..=255).collect::<Vec<_>>()).unwrap();
        std::fs::create_dir(d.join("sub")).unwrap();
        let set = build_file_set(&[d.join("f.bin"), d.join("sub")].map(|p| p.to_string_lossy().into_owned()), MAX_FILES).unwrap();
        let mut cache = None;

        let (r, p) = serve(&set, &req(0, FileContentsFlags::SIZE, 0, 8), &mut cache);
        assert_eq!((r.data_as_size().unwrap(), p), (256, None));

        let (r, p) = serve(&set, &req(0, FileContentsFlags::RANGE, 100, 10), &mut cache);
        assert_eq!(r.data(), (100u8..110).collect::<Vec<_>>());
        assert_eq!(p, Some((0, 110)));

        // Plage débordant la fin : tronquée ; au-delà : vide (position 64 bits).
        let (r, _) = serve(&set, &req(0, FileContentsFlags::RANGE, 250, 100), &mut cache);
        assert_eq!(r.data(), (250u8..=255).collect::<Vec<_>>());
        let (r, p) = serve(&set, &req(0, FileContentsFlags::RANGE, 5 << 30, 100), &mut cache);
        assert!(!r.is_error() && r.data().is_empty());
        assert_eq!(p, Some((0, (5 << 30))));

        // Dossier, index hors limites : erreur.
        assert!(serve(&set, &req(1, FileContentsFlags::RANGE, 0, 10), &mut cache).0.is_error());
        assert!(serve(&set, &req(9, FileContentsFlags::SIZE, 0, 8), &mut cache).0.is_error());
        drop(cache);
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn progress_and_done() {
        let d = tmpdir("progress");
        std::fs::write(d.join("a"), [1u8; 10]).unwrap();
        std::fs::write(d.join("b"), [2u8; 6]).unwrap();
        let set = Arc::new(build_file_set(&[d.join("a"), d.join("b")].map(|p| p.to_string_lossy().into_owned()), MAX_FILES).unwrap());
        let mut p = Progress::new(set);
        let mut ev = Vec::new();
        p.record(0, 4, &mut ev);
        p.record(0, 4, &mut ev); // répétition : rien
        p.record(0, 10, &mut ev);
        p.record(1, 6, &mut ev);
        let json: Vec<String> = ev.iter().map(|e| serde_json::to_string(e).unwrap()).collect();
        assert_eq!(
            json,
            [
                r#"{"t":"fileProgress","name":"a","done":4,"total":10}"#,
                r#"{"t":"fileProgress","name":"a","done":10,"total":10}"#,
                r#"{"t":"fileProgress","name":"b","done":6,"total":6}"#,
                r#"{"t":"clipFilesDone"}"#,
            ]
        );
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn text_helpers() {
        assert_eq!(to_crlf("a\nb\r\nc"), "a\r\nb\r\nc");
        let mut utf16: Vec<u8> = "héllo €".encode_utf16().flat_map(u16::to_le_bytes).collect();
        utf16.extend_from_slice(&[0, 0, 0x41, 0]);
        assert_eq!(decode_text(ClipboardFormatId::CF_UNICODETEXT, &utf16), "héllo €");
        assert_eq!(decode_text(ClipboardFormatId::CF_TEXT, b"abc\0def"), "abc");
        assert!(valid_component("a b.txt") && !valid_component("a:b") && !valid_component(".."));
    }
}
