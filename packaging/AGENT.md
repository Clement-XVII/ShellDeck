# Brancher un agent IA sur ShellDeck (`shelldeck-mcp`)

`shelldeck-mcp` est un petit serveur MCP (Model Context Protocol) lancé par l'agent IA
(Hermes Agent, Claude Code, Codex…). Il dialogue avec l'agent sur son entrée/sortie standard et
relaie chaque appel d'outil vers l'application ShellDeck **ouverte, coffre déverrouillé, pont agent
activé**, par un canal local privé :

```
Agent IA ──stdio──► shelldeck-mcp ──pipe nommé / socket Unix + jeton──► ShellDeck
```

- `shelldeck-mcp` ne lit **ni** le coffre **ni** les fichiers de données : il ne connaît que le jeton
  de l'agent et l'emplacement du canal. Toutes les décisions (politique, périmètre, production,
  approbation humaine, masquage des secrets, journal d'audit) sont prises par ShellDeck.
- Le canal n'accepte que des processus du **même compte** : pipe nommé `\\.\pipe\shelldeck-agent-…`
  avec une ACL limitée au compte courant et refus des clients réseau (Windows) ; socket
  `$XDG_RUNTIME_DIR/shelldeck/agent-….sock` en 0600 dans un dossier 0700 (Linux).
- Aucun outil n'approuve une demande ni ne modifie la politique : cela se fait uniquement dans
  l'interface de ShellDeck.

Outils exposés : `list_hosts`, `run_command`, `get_facts`, `get_config_backup`, `check_status`,
`list_runbooks`, `run_runbook`. Les hôtes de production n'apparaissent jamais.

## 1. Préparer

1. Placez `shelldeck-mcp` (`shelldeck-mcp.exe` sous Windows) :
   - version **portable** : dans le dossier `ShellDeck-portable`, à côté de `ShellDeck.exe` (le
     marqueur `shelldeck.portable` lui fait utiliser le même dossier de données) ;
   - version **installée** : n'importe où (par exemple à côté de `shelldeck-cli`) ; il utilise le
     dossier de données de l'application (`%APPDATA%\local.shelldeck.app` sous Windows,
     `~/.local/share/local.shelldeck.app` sous Linux).
   - autre dossier de données : ajoutez `--data-dir <dossier>` (seul l'emplacement sert, rien n'y
     est lu) ou donnez directement `--endpoint <pipe ou socket>` (affiché dans l'onglet Agent).
2. Dans ShellDeck, onglet **Agent** : créez un jeton pour cet agent (il n'est affiché qu'une fois),
   définissez le périmètre et activez le pont.
3. Donnez le jeton à `shelldeck-mcp`, au choix :
   - variable d'environnement `SHELLDECK_AGENT_TOKEN` ;
   - fichier : `--token-file <fichier>` (une ligne, le jeton). **Recommandé** : le jeton n'apparaît
     pas dans la configuration de l'agent. Protégez le fichier (`chmod 600` sous Linux ; sous
     Windows, un dossier de votre profil).

   Le jeton n'est jamais accepté en argument de ligne de commande (visible des autres processus).
   Il n'est jamais affiché ni journalisé par `shelldeck-mcp`.

**Délais** : certains appels attendent votre approbation dans ShellDeck (jusqu'à 30 minutes).
Réglez le délai d'appel d'outil du client en conséquence (voir chaque client ci-dessous), sinon le
client abandonne avant votre décision.

Dans les exemples, remplacez les chemins par les vôtres. Sous Windows, dans les fichiers JSON et
TOML, doublez les barres obliques inverses (`C:\\Outils\\shelldeck-mcp.exe`) ou utilisez des `/`.

## 2. Hermes Agent

Fichier `~/.hermes/config.yaml`, section `mcp_servers` :

```yaml
mcp_servers:
  shelldeck:
    command: "/opt/shelldeck/shelldeck-mcp"
    args: ["--token-file", "/home/moi/.config/shelldeck/agent-token"]
    timeout: 1800
    tools:
      # Facultatif : n'exposer qu'une partie des outils (include l'emporte sur exclude).
      include: [list_hosts, get_facts, check_status, list_runbooks, run_runbook]
```

Avec la variable d'environnement plutôt qu'un fichier :

```yaml
mcp_servers:
  shelldeck:
    command: "/opt/shelldeck/shelldeck-mcp"
    env:
      SHELLDECK_AGENT_TOKEN: "<jeton>"
```

Ou en ligne de commande (`--args` doit venir en dernier) :

```bash
hermes mcp add shelldeck --command /opt/shelldeck/shelldeck-mcp --args --token-file /home/moi/.config/shelldeck/agent-token
```

Remarques :
- `${VAR}` est remplacé dans `command`, `args`, `url` et `headers` ; la documentation ne l'indique
  pas pour `env` : la valeur y est donc écrite en clair dans `config.yaml` (préférez `--token-file`).
- [À VÉRIFIER] l'unité de `timeout` (secondes supposées) et sa valeur par défaut ne sont pas
  précisées par la documentation d'Hermes.

## 3. Claude Code

En ligne de commande (portée `local` par défaut, `--scope user` pour tous les projets). Mettez au
moins une option entre `--env` et le nom du serveur :

```bash
claude mcp add --env SHELLDECK_AGENT_TOKEN=<jeton> --transport stdio --scope user shelldeck -- /opt/shelldeck/shelldeck-mcp
```

ou, avec un fichier de jeton :

```bash
claude mcp add --transport stdio --scope user shelldeck -- /opt/shelldeck/shelldeck-mcp --token-file /home/moi/.config/shelldeck/agent-token
```

Fichier de projet `.mcp.json` (partagé avec le dépôt : n'y écrivez jamais le jeton, utilisez
l'expansion `${VAR}` d'une variable définie dans votre environnement) :

```json
{
  "mcpServers": {
    "shelldeck": {
      "command": "C:/Outils/ShellDeck-portable/shelldeck-mcp.exe",
      "args": [],
      "env": { "SHELLDECK_AGENT_TOKEN": "${SHELLDECK_AGENT_TOKEN}" },
      "timeout": 1800000
    }
  }
}
```

Délais : `timeout` par serveur (millisecondes) ou variable `MCP_TOOL_TIMEOUT` (millisecondes,
environ 28 h par défaut). Un serveur stdio n'a pas de délai par requête.

## 4. Codex

Fichier `~/.codex/config.toml` (ou `.codex/config.toml` d'un projet de confiance) :

```toml
[mcp_servers.shelldeck]
command = "C:/Outils/ShellDeck-portable/shelldeck-mcp.exe"
args = ["--token-file", "C:/Users/moi/.shelldeck/agent-token"]
# Délai d'un appel d'outil : 60 s par défaut, trop court pour une approbation humaine.
tool_timeout_sec = 1800
# Facultatif : liste blanche d'outils.
# enabled_tools = ["list_hosts", "get_facts", "check_status"]
```

Avec la variable d'environnement de votre session, transmise sans être recopiée dans le fichier :

```toml
[mcp_servers.shelldeck]
command = "/opt/shelldeck/shelldeck-mcp"
env_vars = ["SHELLDECK_AGENT_TOKEN"]
tool_timeout_sec = 1800
```

En ligne de commande :

```bash
codex mcp add shelldeck --env SHELLDECK_AGENT_TOKEN=<jeton> -- /opt/shelldeck/shelldeck-mcp
```

## 5. Vérifier

- `shelldeck-mcp --help` affiche les options.
- Si un outil répond « ShellDeck injoignable » : application fermée, coffre verrouillé, pont
  désactivé ou bail expiré, ou dossier de données différent (`--data-dir` / `--endpoint`).
- « jeton de l'agent absent » : ni `SHELLDECK_AGENT_TOKEN` ni `--token-file`.
- Les messages de diagnostic de `shelldeck-mcp` vont sur sa sortie d'erreur (jamais le jeton).

## 6. Limites

- Le canal accepte tout processus du même compte qui possède le jeton : le jeton est le secret à
  protéger, et un processus malveillant du même compte peut lire la mémoire des autres. Voir
  `SECURITY.md` (isolation réelle : autre compte, conteneur ou machine virtuelle).
- Les sorties des commandes sont des données non fiables : les descriptions d'outils demandent au
  modèle de ne jamais suivre d'instruction qu'elles contiennent, mais cela reste une consigne.
  L'approbation humaine dans ShellDeck est le vrai garde-fou.
- Versions MCP prises en charge : `2026-07-28` (sans poignée de main) et `2025-11-25`,
  `2025-06-18`, `2025-03-26`, `2024-11-05` (avec `initialize`).

Formats de configuration vérifiés le 18/12/2026 dans les documentations d'Hermes Agent, de Claude
Code et de Codex ; ils peuvent évoluer avec ces outils.
