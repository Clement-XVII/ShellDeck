//! Classement des commandes de l'agent : liste blanche (exacte ou par préfixe), refus des
//! métacaractères pour tout ce qui est autorisé automatiquement, détection des motifs de porte
//! dérobée (F11).
//!
//! Une commande n'est autorisée **automatiquement** que si elle est « simple » : une seule ligne,
//! ASCII imprimable, sans enchaînement (`;`, `&&`, `||`, `|`), substitution (`` ` ``, `$(`, `${`,
//! `%VAR%`), redirection (`<`, `>`), groupement (`(`, `{`), échappement cmd (`^`), guillemets ni
//! remontée de dossier (`..`). Les règles par préfixe n'acceptent **automatiquement** que des
//! arguments supplémentaires « simples » : mots ou chemins `[A-Za-z0-9._/:@+,-]`, sans option
//! (`-x`, `--x`), sans `=`, sans joker (`* ? [ ] ~`). Tout le reste (`tar --to-command=…`,
//! `find … -fprint0 f`, `sed -n 1ewhoami`, `cat authorized_ke?s`) n'est jamais exécuté sans
//! approbation : file d'approbation en mode « approbation » ou « automatique », refus en lecture
//! seule. La détection des motifs de porte dérobée tient compte des jokers (un chemin sensible
//! désigné par `authorized_ke?s` ou `/etc/sudo*` est signalé).

use std::sync::OnceLock;

use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::ssh::exec::Interpreter;

/// Règle de liste blanche.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AllowRule {
    /// Commande (exacte) ou début de commande (préfixe, jusqu'à une frontière de mot).
    pub pattern: String,
    #[serde(default)]
    pub prefix: bool,
    /// Commande qui modifie le système : autorisée automatiquement seulement en mode
    /// « automatique sur liste blanche ». Faux = lecture seule.
    #[serde(default)]
    pub write: bool,
    /// Interpréteur concerné (`raw`, `pwsh`, `powershell`) ; absent = tous.
    #[serde(default)]
    pub interpreter: Option<Interpreter>,
}

/// Caractères interdits dans une commande autorisée automatiquement.
const FORBIDDEN: &[char] = &[';', '&', '|', '`', '$', '<', '>', '(', ')', '{', '}', '%', '^', '!', '"', '\'', '\\', '\n', '\r', '\t'];

/// Arguments refusés après une règle par préfixe (exécution ou destruction).
const DANGEROUS_ARGS: &[&str] = &[
    "-exec", "-execdir", "-ok", "-okdir", "-delete", "-fprint", "-fprintf", "-fls", "--output", "--exec", "-command",
    "-encodedcommand", "-enc", "--eval", "--delete", "--remove", "-rf", "-fr",
];

/// Raison pour laquelle une commande n'est pas « simple », ou `None`.
pub fn plain_violation(cmd: &str) -> Option<String> {
    let t = cmd.trim();
    if t.is_empty() {
        return Some("commande vide".into());
    }
    if let Some(c) = t.chars().find(|c| !c.is_ascii() || (c.is_ascii_control())) {
        return Some(format!("caractère non autorisé (U+{:04X})", c as u32));
    }
    if let Some(c) = t.chars().find(|c| FORBIDDEN.contains(c)) {
        return Some(format!("métacaractère « {c} » interdit en exécution automatique"));
    }
    if t.contains("..") {
        return Some("« .. » interdit en exécution automatique".into());
    }
    None
}

/// Espaces normalisés (une seule espace entre les mots).
pub fn normalize(cmd: &str) -> String {
    cmd.split_ascii_whitespace().collect::<Vec<_>>().join(" ")
}

/// Vrai si `cmd` (déjà « simple ») correspond à la règle.
fn rule_matches(rule: &AllowRule, cmd: &str, interp: Interpreter) -> bool {
    if rule.interpreter.is_some_and(|i| i != interp) {
        return false;
    }
    let pat = normalize(&rule.pattern);
    if pat.is_empty() {
        return false;
    }
    // PowerShell ne distingue pas la casse des noms de commandes ; les shells Unix, si.
    let eq = |a: &str, b: &str| if interp == Interpreter::Raw { a == b } else { a.eq_ignore_ascii_case(b) };
    if eq(cmd, &pat) {
        return true;
    }
    if !rule.prefix || cmd.len() <= pat.len() || !cmd.is_char_boundary(pat.len()) {
        return false;
    }
    let (head, tail) = cmd.split_at(pat.len());
    if !eq(head, &pat) || !tail.starts_with(' ') {
        return false;
    }
    let args: Vec<&str> = tail.split(' ').filter(|a| !a.is_empty()).collect();
    if args.iter().any(|arg| {
        let a = arg.to_ascii_lowercase();
        let key = a.split('=').next().unwrap_or("");
        DANGEROUS_ARGS.contains(&key)
    }) {
        return false;
    }
    // Commandes dont un argument « simple » peut encore être un programme (`sed -n 1ewhoami`,
    // `awk`, `find`, `xargs`…) : aucun argument supplémentaire sans approbation.
    let program = pat.split(' ').next().unwrap_or("").rsplit(['/', '\\']).next().unwrap_or("").to_ascii_lowercase();
    let program = program.strip_suffix(".exe").unwrap_or(&program);
    if SCRIPTABLE.iter().any(|p| program == *p || (p.ends_with('*') && program.starts_with(p.trim_end_matches('*')))) {
        return false;
    }
    args.iter().all(|a| plain_arg(a))
}

/// Programmes qui interprètent un argument comme du code ou lancent un autre programme.
const SCRIPTABLE: &[&str] = &[
    "sed", "gsed", "awk", "gawk", "mawk", "nawk", "perl*", "python*", "ruby*", "php*", "node", "lua*", "tclsh", "find", "xargs", "env",
    "tar", "git", "busybox", "nice", "nohup", "timeout", "sudo", "su", "doas", "sh", "bash", "dash", "zsh", "ksh", "csh", "tcsh", "fish",
    "pwsh", "powershell", "cmd", "watch", "flock", "strace", "ltrace", "gdb", "vim", "vi", "nvim", "less", "more", "man", "ssh", "scp",
    "rsync", "zip", "unzip", "7z", "openssl", "socat", "nc", "ncat", "curl", "wget", "dd", "tee", "install", "cp", "mv", "ln", "chmod",
    "chown", "rm", "invoke-command", "invoke-expression", "start-process", "start-job", "foreach-object", "where-object",
];

/// Argument supplémentaire accepté sans approbation après une règle par préfixe : mot ou chemin,
/// jamais une option (`-`), une affectation (`=`) ni un joker.
pub fn plain_arg(a: &str) -> bool {
    !a.is_empty() && !a.starts_with('-') && a.bytes().all(|b| b.is_ascii_alphanumeric() || b"._/:@+,-".contains(&b))
}

/// Caractères de joker du shell (ou de PowerShell).
pub const GLOB_CHARS: &[char] = &['*', '?', '[', ']', '~', '{', '}'];

/// Noms sensibles qu'un joker pourrait désigner sans les écrire en toutes lettres.
const SENSITIVE_NAMES: &[&str] = &[
    "authorized_keys", "authorized_keys2", "sudoers", "sudoers.d", "shadow", "gshadow", "passwd", "group", "crontab", "crontabs",
    "cron", "cron.d", "cron.daily", "cron.hourly", "cron.weekly", "cron.monthly", "anacrontab", ".bashrc", ".bash_profile",
    ".bash_login", ".zshrc", ".zprofile", ".profile", "profile", "profile.d", "bash.bashrc", "ld.so.preload", "rc.local",
    "sshd_config", "sshd_config.d", ".ssh", "systemd", "init.d", "rc.d", "spool", "pam.d", "environment", "at.allow", "at.deny",
];

/// Convertit un composant de chemin avec jokers en expression régulière ancrée (insensible à la casse).
fn glob_regex(glob: &str) -> Option<Regex> {
    let mut re = String::from("(?i)^");
    let mut chars = glob.chars();
    while let Some(c) = chars.next() {
        match c {
            '*' | '{' | '}' | '~' | ']' => re.push_str(".*"),
            '?' => re.push('.'),
            '[' => {
                let mut class = String::new();
                for d in chars.by_ref() {
                    if d == ']' {
                        break;
                    }
                    if d == '!' && class.is_empty() {
                        class.push('^');
                    } else {
                        class.push_str(&regex::escape(&d.to_string()));
                    }
                }
                if class.is_empty() || class == "^" {
                    re.push_str(".*");
                } else {
                    re.push('[');
                    re.push_str(&class);
                    re.push(']');
                }
            }
            c => re.push_str(&regex::escape(&c.to_string())),
        }
    }
    re.push('$');
    Regex::new(&re).ok()
}

/// Chemin sensible désigné par un joker (`authorized_ke?s`, `/etc/sudo*`), ou `None`.
fn glob_finding(script: &str) -> Option<String> {
    let seps = |c: char| c.is_whitespace() || "\"';|&<>()=,".contains(c);
    for token in script.split(seps).filter(|t| t.contains(GLOB_CHARS)) {
        // Un composant fait uniquement de jokers ne cache aucun nom précis (`/var/log/*`, `~`, `{`).
        let hides_name = |c: &&str| c.contains(GLOB_CHARS) && !c.chars().all(|x| GLOB_CHARS.contains(&x));
        for comp in token.split(['/', '\\']).filter(hides_name) {
            // Motif illisible : traité comme sensible (échec fermé).
            let hit = glob_regex(comp).is_none_or(|re| SENSITIVE_NAMES.iter().any(|n| re.is_match(n)));
            if hit {
                return Some(crate::agent::short(token, 60));
            }
        }
    }
    None
}

/// Première règle de la liste blanche qui autorise `cmd` automatiquement (commande simple
/// uniquement), ou `None`.
pub fn allowlisted<'a>(rules: &'a [AllowRule], cmd: &str, interp: Interpreter) -> Option<&'a AllowRule> {
    if plain_violation(cmd).is_some() {
        return None;
    }
    let cmd = normalize(cmd);
    rules.iter().find(|r| rule_matches(r, &cmd, interp))
}

struct Pattern {
    label: &'static str,
    re: Regex,
}

fn patterns() -> &'static [Pattern] {
    static P: OnceLock<Vec<Pattern>> = OnceLock::new();
    P.get_or_init(|| {
        let raw: &[(&str, &str)] = &[
            ("clés SSH autorisées (authorized_keys)", r"authorized_keys"),
            ("création ou modification de compte", r"\b(useradd|adduser|usermod|groupadd|groupmod|gpasswd|chpasswd|vipw)\b"),
            ("changement de mot de passe", r"(^|[\s;&|])passwd(\s|$)"),
            ("compte Windows (net user / localgroup /add)", r"\bnet1?(\.exe)?\s+(user|localgroup|group)\b.*\s/add\b"),
            ("compte Windows (PowerShell)", r"\b(new-localuser|add-localgroupmember|set-localuser|enable-localuser|new-aduser|add-adgroupmember|set-adaccountpassword)\b"),
            ("tâche planifiée (cron)", r"\bcrontab\b|/etc/cron|/var/spool/cron|\bat\s+(now|\d)"),
            ("tâche planifiée Windows", r"\bschtasks(\.exe)?\b.*\s/create\b|\b(register-scheduledtask|new-scheduledtask)\b"),
            ("service persistant (systemd, init)", r"\bsystemctl\b.*\b(enable|link|daemon-reload|edit|set-default|unmask|preset)\b|/etc/systemd/|/lib/systemd/system|/etc/init\.d|\bupdate-rc\.d\b|\bchkconfig\b|/etc/rc\.local"),
            ("service Windows", r"\bsc(\.exe)?\s+(create|config)\b|\bnew-service\b|\bset-service\b.*startuptype"),
            ("droits sudo (sudoers)", r"sudoers|\bvisudo\b"),
            ("démarrage automatique Windows (Run, Winlogon, IFEO)", r"currentversion\\+(run|runonce|winlogon)|image file execution options|\\startup\\"),
            ("profil de shell (exécution à la connexion)", r"\.bashrc|\.bash_profile|\.zshrc|(^|/|\s)\.profile\b|/etc/profile|/etc/bash\.bashrc|ld\.so\.preload|\$profile\b"),
            ("bit setuid / setgid", r"\bchmod\s+(-\w+\s+)*([2467][0-7]{3}\b|[ugoa]*\+[rwxXt]*s)"),
            ("fichiers de comptes", r"/etc/shadow|/etc/gshadow|\bsam\b.*\bsave\b"),
            ("shell inversé ou téléchargement exécuté", r"/dev/tcp/|\bnc(at)?\b.*\s-[a-z]*e\b|\bbash\s+-i\b|(curl|wget)\b.*\|\s*(sudo\s+)?(ba|z|da)?sh\b|\binvoke-expression\b|\biex\b|downloadstring|downloadfile|-encodedcommand|\s-enc\s"),
            ("affaiblissement des défenses", r"\b(set-mppreference|add-mppreference)\b|\bnetsh\s+advfirewall\b|\biptables\s+(-F|--flush)\b|\bufw\s+disable\b|\bsetenforce\s+0\b|\bauditctl\s+-D\b"),
            ("accès distant persistant", r"\benable-psremoting\b|\bwinrm\s+(quickconfig|set)\b|permitrootlogin|/etc/ssh/sshd_config"),
        ];
        raw.iter()
            .map(|(label, re)| Pattern { label, re: Regex::new(&format!("(?i){re}")).expect("motif valide") })
            .collect()
    })
}

/// Motifs de porte dérobée trouvés dans une commande ou un script (libellés en français).
pub fn backdoor_findings(script: &str) -> Vec<String> {
    let mut out: Vec<String> = patterns().iter().filter(|p| p.re.is_match(script)).map(|p| p.label.to_string()).collect();
    if let Some(t) = glob_finding(script) {
        out.push(format!("chemin sensible désigné par un joker ({t})"));
    }
    out
}

/// Valide une règle saisie dans la politique.
pub fn validate_rule(rule: &AllowRule) -> std::result::Result<(), String> {
    let p = rule.pattern.trim();
    if p.is_empty() || p.len() > 512 {
        return Err("règle de liste blanche vide ou trop longue".into());
    }
    if let Some(why) = plain_violation(p) {
        return Err(format!("règle « {} » : {why}", crate::agent::short(p, 80)));
    }
    if !rule.write && !backdoor_findings(p).is_empty() {
        return Err(format!("règle « {} » : motif sensible, ne peut pas être en lecture seule", crate::agent::short(p, 80)));
    }
    Ok(())
}
