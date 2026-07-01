"""
Hardcoded mapping from UNSW-NB15 attack categories to MITRE ATT&CK
(Enterprise) tactics/techniques.

These are best-effort, representative mappings. UNSW-NB15's attack
categories are broad (dataset-level) labels and don't correspond 1:1
to specific MITRE techniques, so each entry picks the tactic/technique
that most closely matches the *behavior* the category represents.
"""

MITRE_MAPPING = {
    "Normal": {
        "tactic_id": "N/A",
        "tactic_name": "N/A",
        "technique_id": "N/A",
        "technique_name": "Benign traffic",
    },
    "Fuzzers": {
        "tactic_id": "TA0043",
        "tactic_name": "Reconnaissance",
        "technique_id": "T1595",
        "technique_name": "Active Scanning",
    },
    "Analysis": {
        "tactic_id": "TA0043",
        "tactic_name": "Reconnaissance",
        "technique_id": "T1595.002",
        "technique_name": "Active Scanning: Vulnerability Scanning",
    },
    "Backdoor": {
        "tactic_id": "TA0011",
        "tactic_name": "Command and Control",
        "technique_id": "T1219",
        "technique_name": "Remote Access Software",
    },
    "DoS": {
        "tactic_id": "TA0040",
        "tactic_name": "Impact",
        "technique_id": "T1498",
        "technique_name": "Network Denial of Service",
    },
    "Exploits": {
        "tactic_id": "TA0001",
        "tactic_name": "Initial Access",
        "technique_id": "T1190",
        "technique_name": "Exploit Public-Facing Application",
    },
    "Generic": {
        "tactic_id": "TA0005",
        "tactic_name": "Defense Evasion",
        "technique_id": "T1600",
        "technique_name": "Weaken Encryption",
    },
    "Reconnaissance": {
        "tactic_id": "TA0043",
        "tactic_name": "Reconnaissance",
        "technique_id": "T1595",
        "technique_name": "Active Scanning",
    },
    "Shellcode": {
        "tactic_id": "TA0002",
        "tactic_name": "Execution",
        "technique_id": "T1059",
        "technique_name": "Command and Scripting Interpreter",
    },
    "Worms": {
        "tactic_id": "TA0008",
        "tactic_name": "Lateral Movement",
        "technique_id": "T1210",
        "technique_name": "Exploitation of Remote Services",
    },
}


def get_mitre_info(attack_cat: str) -> dict:
    """Return the MITRE mapping dict for a predicted attack category,
    falling back to an 'Unknown' entry for unseen labels."""
    return MITRE_MAPPING.get(
        attack_cat,
        {
            "tactic_id": "Unknown",
            "tactic_name": "Unknown",
            "technique_id": "Unknown",
            "technique_name": "Unknown",
        },
    )
