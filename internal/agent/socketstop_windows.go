package agent

// socketFailureStops: on Windows the agent stops when its pipe fails (ADR-0088: another program holds the name); the
// recovery actions of the service start it again (S-384).
const socketFailureStops = true
