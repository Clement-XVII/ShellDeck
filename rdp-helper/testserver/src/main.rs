//! Faux serveur RDP (TLS + NLA) pour les tests : un carré rouge 64×64 en (10, 10) sur fond
//! noir, identifiants imposés, touches reçues écrites sur la sortie standard (« KEY code »),
//! presse-papiers : voir clip.rs (commande « COPY texte » sur l'entrée standard).
//! Usage : rdp-testserver <port> <utilisateur> <mot de passe>
mod clip;

use std::num::{NonZeroU16, NonZeroUsize};

use ironrdp_server::{
    BitmapUpdate, Credentials, DesktopSize, DisplayUpdate, KeyboardEvent, MouseEvent, PixelFormat, RdpServer, RdpServerDisplay,
    RdpServerDisplayUpdates, RdpServerInputHandler, TlsIdentityCtx,
};

struct Input;
impl RdpServerInputHandler for Input {
    fn keyboard(&mut self, e: KeyboardEvent) {
        if let KeyboardEvent::Pressed { code, extended } = e {
            println!("KEY {}{code:02x}", if extended { "e0" } else { "" });
        }
    }
    fn mouse(&mut self, _e: MouseEvent) {}
}

struct Display;
#[async_trait::async_trait]
impl RdpServerDisplay for Display {
    async fn size(&mut self) -> DesktopSize {
        DesktopSize { width: 640, height: 480 }
    }
    async fn updates(&mut self) -> anyhow::Result<Box<dyn RdpServerDisplayUpdates>> {
        Ok(Box::new(Updates { sent: false }))
    }
}

struct Updates {
    sent: bool,
}
#[async_trait::async_trait]
impl RdpServerDisplayUpdates for Updates {
    async fn next_update(&mut self) -> anyhow::Result<Option<DisplayUpdate>> {
        if self.sent {
            std::future::pending::<()>().await;
        }
        self.sent = true;
        // BGRA : rouge opaque.
        let data: Vec<u8> = std::iter::repeat_n([0u8, 0, 255, 255], 64 * 64).flatten().collect();
        Ok(Some(DisplayUpdate::Bitmap(BitmapUpdate {
            x: 10,
            y: 10,
            width: NonZeroU16::new(64).unwrap(),
            height: NonZeroU16::new(64).unwrap(),
            format: PixelFormat::BgrA32,
            data: data.into(),
            stride: NonZeroUsize::new(64 * 4).unwrap(),
        })))
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let port: u16 = args[1].parse()?;
    let dir = std::env::temp_dir().join(format!("rdp-testserver-{port}"));
    std::fs::create_dir_all(&dir)?;
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
    std::fs::write(dir.join("cert.pem"), cert.cert.pem())?;
    std::fs::write(dir.join("key.pem"), cert.key_pair.serialize_pem())?;
    let id = TlsIdentityCtx::init_from_paths(&dir.join("cert.pem"), &dir.join("key.pem"))?;
    let shared = clip::Shared::default();
    let mut server = RdpServer::builder()
        .with_addr(([127, 0, 0, 1], port))
        .with_hybrid(id.make_acceptor()?, id.pub_key.clone())
        .with_input_handler(Input)
        .with_display_handler(Display)
        .with_cliprdr_factory(Some(Box::new(clip::Factory(shared.clone()))))
        .build();
    server.set_credentials(Some(Credentials { username: args[2].clone(), password: args[3].clone(), domain: None }));
    // Commandes de test sur l'entrée standard.
    let cmds = shared.clone();
    std::thread::spawn(move || {
        for line in std::io::stdin().lines().map_while(Result::ok) {
            if let Some(t) = line.strip_prefix("COPY ") {
                clip::copy(&cmds, t.to_owned());
            }
        }
    });
    println!("READY");
    server.run().await
}
