// Traductions anglaises : éditeur de playbook (branchements par étape).
export default {
  "Un playbook enchaîne plusieurs étapes sur chaque hôte, sur la même connexion. Pour chaque étape, choisissez la suite en cas de succès ({ok}) et d'échec ({ko}) : étape suivante, arrêt, ou saut vers une autre étape. Les variables {vars} sont demandées au lancement.":
    "A playbook chains several steps on each host over the same connection. For each step, choose what happens on success ({ok}) and on failure ({ko}): next step, stop, or jump to another step. {vars} variables are prompted at launch.",
  "L'étape est ignorée si la dernière étape exécutée a échoué.": "The step is skipped if the last executed step failed.",
  "Si l'étape réussit (code de sortie 0) : passer à l'étape suivante, arrêter le playbook pour cet hôte (compté comme réussi), ou aller à une autre étape.":
    "If the step succeeds (exit code 0): go to the next step, stop the playbook for this host (counted as success), or jump to another step.",
  "Si l'étape échoue (code de sortie non nul, erreur ou délai dépassé) : arrêter le playbook pour cet hôte, continuer quand même (l'hôte reste en échec), ou aller à une autre étape (ex. remédiation ; l'échec est alors considéré comme traité).":
    "If the step fails (non-zero exit code, error or timeout): stop the playbook for this host, continue anyway (the host stays failed), or jump to another step (e.g. remediation; the failure is then considered handled).",
  "Délai maximal de l'étape, en secondes : au-delà, l'étape est en échec.": "Maximum step duration, in seconds: beyond it, the step fails.",
  "suivante": "next",
  "arrêter": "stop",
  "continuer": "continue",
} satisfies Record<string, string>;
