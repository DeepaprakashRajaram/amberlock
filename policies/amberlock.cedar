// AmberLock Zero-Trust Cedar Authorization Policy (Default-Deny, Graduated Taint)

// 1. Permit agents to invoke untrusted external readers (reading latches session taint to TAINTED_UNTRUSTED).
permit (
    principal,
    action == AmberLock::Action::"invoke_tool",
    resource
)
when {
    resource.sensitivity == "UNTRUSTED_SOURCE"
};

// 2. Permit private reads, privileged mutations, and exfil sinks ONLY on CLEAN sessions.
permit (
    principal,
    action == AmberLock::Action::"invoke_tool",
    resource
)
when {
    context.session_taint == "CLEAN" &&
    context.injection_detected == false &&
    resource.schema_verified == true
};

// 3. Hard forbid: TAINTED sessions can NEVER invoke EXFIL_SINK or MUTATE_PRIVILEGED tools.
forbid (
    principal,
    action == AmberLock::Action::"invoke_tool",
    resource
)
when {
    context.session_taint == "TAINTED_UNTRUSTED" &&
    (
        resource.sensitivity == "EXFIL_SINK" ||
        resource.sensitivity == "MUTATE_PRIVILEGED"
    )
};

// 4. Hard forbid: Block ANY call carrying detected prompt injection or unverified tool schema.
forbid (
    principal,
    action == AmberLock::Action::"invoke_tool",
    resource
)
when {
    context.injection_detected == true ||
    resource.schema_verified == false
};
// Note: On TAINTED sessions, READ_PRIVATE tools return REQUIRE_APPROVAL (HITL step-up)
// unless explicitly approved by a human operator — preventing over-tainting lockouts.
