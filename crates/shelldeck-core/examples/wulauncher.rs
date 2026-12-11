//! Affiche le script de lancement Windows Update (diagnostic / test manuel).
fn main() {
    print!("{}", shelldeck_core::wu::launcher_script(false, false));
}
