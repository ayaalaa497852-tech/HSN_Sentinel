"""Declarative, recommendation-only rules using the approved ActionType enum."""
from core.shared_state import ActionType as A, AttackType as T, Severity as S

APPROVAL_REQUIRED = frozenset({A.BLOCK_IP, A.ISOLATE_HOST, A.DISABLE_ACCOUNT, A.RESET_CREDENTIALS})
# Each rule: action, evidence target category, explanation.
RULES = {
    T.DOS: [(A.ESCALATE, 'destination', 'Review traffic volume and consider rate limiting with the network owner.'), (A.MONITOR, 'destination', 'Observe service availability and traffic trends.')],
    T.PORT_SCAN: [(A.MONITOR, 'source', 'Review repeated connection attempts and exposed services.'), (A.ESCALATE, 'source', 'Ask an analyst to verify whether scanning is authorized.')],
    T.BRUTE_FORCE: [(A.RESET_CREDENTIALS, 'user', 'Review potential credential compromise and consider a controlled reset.'), (A.DISABLE_ACCOUNT, 'user', 'Consider temporary account restriction only after verifying unauthorized access.'), (A.MONITOR, 'source', 'Review authentication attempts and subsequent successful logins.')],
    T.MALWARE: [(A.ISOLATE_HOST, 'host', 'Consider isolating the affected host after validating malware evidence.'), (A.ESCALATE, 'host', 'Request malware analysis and evidence preservation.')],
    T.DATA_EXFILTRATION: [(A.ISOLATE_HOST, 'host', 'Consider containment after verifying unauthorized outbound transfer.'), (A.MONITOR, 'source', 'Review outbound volume and destination evidence.')],
    T.PRIVILEGE_ESCALATION: [(A.DISABLE_ACCOUNT, 'user', 'Review unauthorized privilege changes before restricting the account.'), (A.ESCALATE, 'host', 'Review privilege changes and audit evidence.')],
    T.PHISHING: [(A.RESET_CREDENTIALS, 'user', 'Consider credential reset if exposure is verified.'), (A.ESCALATE, 'user', 'Request investigation of potential phishing exposure.')],
    T.ANOMALY: [(A.MONITOR, 'any', 'Collect additional evidence before classifying unusual activity.'), (A.ESCALATE, 'any', 'Request manual review of the unexplained anomaly.')],
    T.UNKNOWN: [(A.ESCALATE, 'any', 'Request manual classification; available evidence is inconclusive.'), (A.MONITOR, 'any', 'Collect additional evidence without changing the environment.')],
    T.NORMAL: [(A.NO_ACTION, 'none', 'No suspicious activity was identified.')],
}
PRIORITY = {S.CRITICAL: 1, S.HIGH: 2, S.MEDIUM: 3, S.LOW: 4, S.INFO: 5}
