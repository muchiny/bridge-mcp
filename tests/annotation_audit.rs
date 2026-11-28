//! Annotation/Group audit — guards against silent regressions where a
//! tool is registered with an annotation that doesn't match its name.
//!
//! Rules are based on suffixes in the tool name. They are intentionally
//! coarse and ride a small allowlist for legitimate exceptions
//! (`*_show_run` is a CLI command that READS the running config — read-only
//! despite the `_run` suffix).
//!
//! When you add a tool that violates a rule, fix the annotation. If the
//! tool is a true exception, add it to ALLOWLIST with a comment explaining
//! why.

use bridge_mcp::mcp::registry::{ToolAnnotationKind, ToolRegistryEntry};

const MUTATION_SUFFIXES: &[&str] = &[
    "_apply",
    "_set",
    "_enable",
    "_disable",
    "_install",
    "_remove",
    "_restart",
    "_reload",
    "_start",
    "_write",
    "_chmod",
    "_chown",
    "_patch",
    "_create",
    "_add",
    "_modify",
    "_update",
    "_distribute",
    "_trigger",
    "_allow",
    "_deny",
    "_mount",
    "_umount",
];

const DESTRUCTIVE_SUFFIXES: &[&str] = &["_delete", "_kill", "_uninstall", "_rollback", "_destroy"];

const ALLOWLIST: &[(&str, ToolAnnotationKind)] = &[
    ("ssh_net_equip_show_run", ToolAnnotationKind::ReadOnly),
    ("ssh_recording_start", ToolAnnotationKind::Mutating),
    ("ssh_recording_stop", ToolAnnotationKind::Mutating),
    ("ssh_session_create", ToolAnnotationKind::Mutating),
    ("ssh_session_close", ToolAnnotationKind::Mutating),
    ("ssh_tunnel_create", ToolAnnotationKind::Mutating),
    ("ssh_tunnel_close", ToolAnnotationKind::Mutating),
    // Runbooks execute arbitrary YAML-defined steps (which may include
    // destructive commands), so the handler annotates this `destructive`
    // to force the elicitation gate — same rationale as ssh_exec /
    // ssh_ansible_adhoc. Allowlist kept in sync with that (was Mutating).
    ("ssh_runbook_execute", ToolAnnotationKind::Destructive),
    ("ssh_helm_rollback", ToolAnnotationKind::Destructive),
    ("ssh_helm_uninstall", ToolAnnotationKind::Destructive),
    ("ssh_helm_install", ToolAnnotationKind::Mutating),
    ("ssh_pkg_install", ToolAnnotationKind::Mutating),
    ("ssh_pkg_remove", ToolAnnotationKind::Destructive),
    ("ssh_user_delete", ToolAnnotationKind::Destructive),
    ("ssh_group_delete", ToolAnnotationKind::Destructive),
    ("ssh_process_kill", ToolAnnotationKind::Destructive),
    ("ssh_win_process_kill", ToolAnnotationKind::Destructive),
    ("ssh_storage_umount", ToolAnnotationKind::Mutating),
    ("ssh_storage_mount", ToolAnnotationKind::Mutating),
    ("ssh_crictl_rmi", ToolAnnotationKind::Destructive), // crictl rmi: image deletion — irreversible, _rmi suffix not in auto list
    ("ssh_k3s_etcd_snapshot_save", ToolAnnotationKind::Mutating), // etcd snapshot save: _save suffix not in MUTATION_SUFFIXES
    ("ssh_k3s_ctr_images", ToolAnnotationKind::Mutating), // ctr images: _images suffix not in any auto list; import mutates containerd image store
    ("ssh_k3s_cert_rotate", ToolAnnotationKind::Destructive), // cert rotate: irreversible cert regen, _rotate not auto-detected
    ("ssh_k3s_killall", ToolAnnotationKind::Destructive), // killall: kills all k3s processes+containers, _killall not auto-detected
    ("ssh_k3s_upgrade", ToolAnnotationKind::Destructive), // upgrade: re-runs installer, can break node, _upgrade not auto-detected
    ("ssh_k8s_localpath_gc", ToolAnnotationKind::Destructive), // _gc suffix not in DESTRUCTIVE_SUFFIXES; apply=true runs rm -rf on host dirs
];

fn allowed(name: &str, kind: ToolAnnotationKind) -> bool {
    ALLOWLIST
        .iter()
        .any(|(allowed_name, allowed_kind)| *allowed_name == name && *allowed_kind == kind)
}

fn matches_suffix(name: &str, suffixes: &[&str]) -> bool {
    suffixes.iter().any(|suf| name.ends_with(suf))
}

#[test]
fn no_tool_has_empty_group() {
    let mut violations = vec![];
    for entry in inventory::iter::<ToolRegistryEntry>() {
        if entry.group.is_empty() {
            violations.push(entry.name);
        }
    }
    assert!(
        violations.is_empty(),
        "tools registered with empty group: {violations:?}"
    );
}

#[test]
fn no_tool_has_empty_name() {
    let mut violations = vec![];
    for entry in inventory::iter::<ToolRegistryEntry>() {
        if entry.name.is_empty() {
            violations.push(entry.group);
        }
    }
    assert!(
        violations.is_empty(),
        "tools registered with empty name in groups: {violations:?}"
    );
}

#[test]
fn mutation_suffix_implies_not_read_only() {
    let mut violations = vec![];
    for entry in inventory::iter::<ToolRegistryEntry>() {
        if entry.annotation_kind != ToolAnnotationKind::ReadOnly {
            continue;
        }
        if matches_suffix(entry.name, MUTATION_SUFFIXES)
            && !allowed(entry.name, ToolAnnotationKind::ReadOnly)
        {
            violations.push(entry.name);
        }
    }
    assert!(
        violations.is_empty(),
        "tools with mutation-suffixed names but `read_only` annotation \
         (should be `mutating` or `mutating_idempotent`): {violations:#?}\n\
         If a tool is a legitimate exception, add it to ALLOWLIST in \
         tests/annotation_audit.rs with a justification."
    );
}

#[test]
fn destructive_suffix_implies_destructive() {
    let mut violations = vec![];
    for entry in inventory::iter::<ToolRegistryEntry>() {
        if entry.annotation_kind == ToolAnnotationKind::Destructive {
            continue;
        }
        if matches_suffix(entry.name, DESTRUCTIVE_SUFFIXES)
            && !allowed(entry.name, entry.annotation_kind)
        {
            violations.push((entry.name, entry.annotation_kind));
        }
    }
    assert!(
        violations.is_empty(),
        "tools with destructive-suffixed names but non-destructive annotation: {violations:#?}\n\
         If a tool is reversible/idempotent, add it to ALLOWLIST in \
         tests/annotation_audit.rs with a justification."
    );
}

/// Tools whose NAME does not carry a destructive suffix but whose normal
/// operation can irreversibly destroy/overwrite data or run arbitrary
/// commands. The suffix-based rules above cannot catch these, so they are
/// pinned here: each MUST be annotated `destructive` so the
/// `require_elicitation_on_destructive` gate can confirm before they run.
/// (Audit 2026-06-20.)
const BEHAVIORAL_DESTRUCTIVE: &[&str] = &[
    "ssh_exec",             // arbitrary shell (rm -rf, mkfs, dd)
    "ssh_aws_cli",          // raw AWS passthrough (ec2 terminate, s3 rm, iam delete)
    "ssh_ansible_adhoc",    // arbitrary module exec (shell -a "rm ...")
    "ssh_db_restore",       // overwrites the target database
    "ssh_backup_restore",   // overwrites files at the restore destination
    "ssh_docker_compose",   // `down` removes containers + networks
    "ssh_podman_compose",   // `down -v` / `rm -v` delete volumes, `kill`, `down --rmi all`
    "ssh_esxi_snapshot",    // `remove_all` permanently deletes snapshots
    "ssh_ldap_modify",      // LDIF `changetype: delete` removes entries
    "ssh_ldap_add",         // ldapadd carries out a `changetype: delete` record too
    "ssh_vault_write",      // overwrites a secret (KV v1 has no versioning)
    "ssh_pkg_update",       // full system upgrade can remove/replace packages
    "ssh_k8s_drain", // kubectl drain evicts all pods from a node — irreversible workload disruption
    "ssh_crictl_rmi", // crictl rmi: image deletion is irreversible without a fresh pull
    "ssh_k3s_cert_rotate", // regenerates TLS certs; botched rotate can lock the API server
    "ssh_k3s_killall", // kills ALL k3s processes + containers + network namespaces
    "ssh_k3s_upgrade", // re-runs installer, swaps binary, can break the node
    "ssh_helm_repo_remove", // removes repo registration from local config — irreversible without re-adding
    "ssh_k8s_localpath_gc", // apply=true runs rm -rf on orphaned PV host dirs — data cannot be recovered
    // The three playbook runners execute a whole playbook (arbitrary tasks on the targets).
    // `recap` and `run_background` were `mutating` until the inventory/connection allow-list fix.
    "ssh_ansible_playbook",
    "ssh_ansible_recap",
    "ssh_ansible_run_background",
    // A clone fills a directory with files chosen by whoever controls the repository,
    // anywhere the account can write that is not hidden (maintainer decision 8.0.0:
    // it asks for confirmation; it was `mutating`).
    "ssh_git_clone",
    // A command the caller writes, run as ssh_exec runs one: on several hosts, in a
    // session, in a PTY, in a container or a pod, or later by cron (TM-201; each was
    // `mutating`, which let a client run through them what ssh_exec asks about).
    "ssh_exec_multi",
    "ssh_session_exec",
    "ssh_pty_exec",
    "ssh_canary_exec",
    "ssh_rolling_exec",
    "ssh_fleet_diff",
    "ssh_docker_exec",
    "ssh_podman_exec",
    "ssh_crictl_exec",
    "ssh_k8s_exec",
    "ssh_cron_add",
    // A statement the caller writes, run by the database or the store: any SQL
    // (DROP, DELETE, and with a superuser role `COPY ... TO PROGRAM`, which runs a
    // program on the server) or a Redis command the allowlist admits (`DEL`,
    // `RENAME`, `SET`, `RESTORE`).
    "ssh_db_query",
    "ssh_postgresql_query",
    "ssh_mysql_query",
    "ssh_redis_cli",
];

#[test]
fn behavioral_destructive_tools_are_destructive() {
    use std::collections::HashMap;
    let kinds: HashMap<&str, ToolAnnotationKind> = inventory::iter::<ToolRegistryEntry>()
        .map(|e| (e.name, e.annotation_kind))
        .collect();
    let mut violations = vec![];
    for name in BEHAVIORAL_DESTRUCTIVE {
        match kinds.get(name) {
            Some(ToolAnnotationKind::Destructive) => {}
            Some(other) => violations.push(format!("{name}: {other:?} (expected Destructive)")),
            None => violations.push(format!("{name}: not registered (stale entry?)")),
        }
    }
    assert!(
        violations.is_empty(),
        "behaviorally-destructive tools must be annotated `destructive` \
         (edit the handler macro, or remove from BEHAVIORAL_DESTRUCTIVE if \
         intentionally downgraded): {violations:#?}"
    );
}

/// The calls by which a handler submits a command it was given to the
/// command policy: `validate_free_form_command` for a fragment spliced into a
/// built command, `execute_use_case.validate` for a whole command. A handler
/// that makes one runs what the caller wrote.
const CALLS_THAT_JUDGE_A_GIVEN_COMMAND: &[&str] =
    &["validate_free_form_command(", "execute_use_case.validate("];

/// The source of a handler without its comments and with no whitespace, so
/// that a call cut over two lines (`ctx.execute_use_case` then `.validate(`)
/// reads as one, and a doc comment that names a call is not one.
fn code_of(source: &str) -> String {
    source
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .flat_map(str::chars)
        .filter(|c| !c.is_whitespace())
        .collect()
}

/// The names declared by the `#[mcp_tool(…)]` and `#[mcp_standard_tool(…)]`
/// attributes of a handler, read from its code as [`code_of`] returns it.
fn declared_tools(code: &str) -> Vec<String> {
    let mut names = Vec::new();
    for attribute in ["#[mcp_tool(", "#[mcp_standard_tool("] {
        for after in code.split(attribute).skip(1) {
            let arguments = after
                .split_once(")]")
                .map_or(after, |(arguments, _)| arguments);
            let Some((_, rest)) = arguments.split_once("name=\"") else {
                continue;
            };
            if let Some((name, _)) = rest.split_once('"') {
                names.push(name.to_string());
            }
        }
    }
    names
}

/// A tool whose handler submits a command it was given to the command policy
/// runs what its caller wrote, as `ssh_exec` does, so it is annotated
/// `destructive` and asks before it runs. A handler that hands the policy a
/// command it was given fails here until its annotation says so; the list
/// above does not have to know it. A handler that forgets the validator is
/// not seen here: [`a_tool_whose_schema_takes_a_command_is_destructive`] sees
/// it when its schema names the command as the other tools do.
#[test]
fn a_tool_that_runs_a_command_it_is_given_is_destructive() {
    use std::collections::HashMap;
    let kinds: HashMap<&str, ToolAnnotationKind> = inventory::iter::<ToolRegistryEntry>()
        .map(|e| (e.name, e.annotation_kind))
        .collect();
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/src/mcp/tool_handlers");
    let mut judged = Vec::new();
    let mut violations = Vec::new();
    for entry in std::fs::read_dir(dir).expect("the handlers directory is readable") {
        let path = entry.expect("a directory entry").path();
        if path.extension().is_none_or(|ext| ext != "rs") {
            continue;
        }
        let source = std::fs::read_to_string(&path).expect("a handler is UTF-8");
        let code = code_of(&source);
        if !CALLS_THAT_JUDGE_A_GIVEN_COMMAND
            .iter()
            .any(|call| code.contains(call))
        {
            continue;
        }
        let names = declared_tools(&code);
        if names.is_empty() {
            violations.push(format!(
                "{}: judges a command and declares no tool",
                path.display()
            ));
        }
        for name in names {
            match kinds.get(name.as_str()) {
                Some(ToolAnnotationKind::Destructive) => {}
                other => violations.push(format!("{name}: {other:?} (expected Destructive)")),
            }
            judged.push(name);
        }
    }
    assert!(
        judged.iter().any(|name| name == "ssh_exec")
            && judged.iter().any(|name| name == "ssh_docker_exec"),
        "the scan no longer sees ssh_exec or ssh_docker_exec: a call was renamed, so \
         CALLS_THAT_JUDGE_A_GIVEN_COMMAND is out of date (found {judged:?})"
    );
    assert!(
        violations.is_empty(),
        "a tool that runs a command it is given must be annotated `destructive`: {violations:#?}"
    );
}

/// The names an input schema gives a command the tool runs: a command line
/// (`command`, `commands`, `script`), the command run after each step
/// (`health_check`), its words (`argv`), or a statement a database or a
/// directory runs (`query`, `ldif`).
const PROPERTIES_THAT_CARRY_A_COMMAND: &[&str] = &[
    "command",
    "commands",
    "script",
    "health_check",
    "argv",
    "query",
    "ldif",
];

/// Tools whose schema gives one of those names to something nothing runs,
/// and why they keep their annotation.
const NOT_A_COMMAND_LINE: &[(&str, &str)] = &[
    (
        "ssh_pkg_search",
        "`query` is a package name the package manager searches for",
    ),
    (
        "ssh_win_update_search",
        "`query` is a keyword searched for in the titles of updates",
    ),
];

/// A tool whose input schema takes a command, under one of the names of
/// [`PROPERTIES_THAT_CARRY_A_COMMAND`], is annotated `destructive`, whether or
/// not its handler submits that command to the policy: a handler that splices
/// it into its command line and forgets the validator fails here. A command
/// given under another name is seen by neither rule (TM-101).
#[test]
fn a_tool_whose_schema_takes_a_command_is_destructive() {
    let mut violations = Vec::new();
    let mut carriers = Vec::new();
    for entry in inventory::iter::<ToolRegistryEntry>() {
        let schema: serde_json::Value =
            serde_json::from_str((entry.factory)().schema().input_schema)
                .expect("every input schema is JSON");
        let Some(properties) = schema
            .get("properties")
            .and_then(serde_json::Value::as_object)
        else {
            continue;
        };
        let named: Vec<&str> = PROPERTIES_THAT_CARRY_A_COMMAND
            .iter()
            .copied()
            .filter(|property| properties.contains_key(*property))
            .collect();
        if named.is_empty() {
            continue;
        }
        carriers.push(entry.name);
        let excepted = NOT_A_COMMAND_LINE
            .iter()
            .any(|(name, _)| *name == entry.name);
        if entry.annotation_kind != ToolAnnotationKind::Destructive && !excepted {
            violations.push(format!(
                "{}: {:?}, takes {named:?} (expected Destructive)",
                entry.name, entry.annotation_kind
            ));
        }
    }
    for (name, _) in NOT_A_COMMAND_LINE {
        assert!(
            carriers.contains(name),
            "{name} is in NOT_A_COMMAND_LINE but its schema takes no command: remove it"
        );
    }
    assert!(
        carriers.contains(&"ssh_exec"),
        "the scan no longer sees ssh_exec's `command`: PROPERTIES_THAT_CARRY_A_COMMAND \
         is out of date (found {carriers:?})"
    );
    assert!(
        violations.is_empty(),
        "a tool whose schema takes a command must be annotated `destructive`, or be \
         listed in NOT_A_COMMAND_LINE with its reason: {violations:#?}"
    );
}

/// The `ALLOWLIST` records the intended annotation for tools whose name
/// suffix does not imply it. The registered annotation must actually
/// match that intent — otherwise the allowlist silently disagrees with
/// the handler macro. This caught `ssh_session_close` / `ssh_tunnel_close`
/// being annotated `destructive` while the allowlist (correctly) lists
/// them as `Mutating`, which needlessly tripped the
/// `require_elicitation_on_destructive` gate on routine cleanup.
/// (Audit 2026-07-03.)
#[test]
fn allowlist_matches_registered_annotation() {
    use std::collections::HashMap;
    let kinds: HashMap<&str, ToolAnnotationKind> = inventory::iter::<ToolRegistryEntry>()
        .map(|e| (e.name, e.annotation_kind))
        .collect();
    let mut violations = vec![];
    for (name, expected) in ALLOWLIST {
        match kinds.get(name) {
            Some(actual) if actual == expected => {}
            Some(actual) => {
                violations.push(format!(
                    "{name}: registered {actual:?}, allowlist says {expected:?}"
                ));
            }
            None => violations.push(format!(
                "{name}: in ALLOWLIST but not registered (stale entry?)"
            )),
        }
    }
    assert!(
        violations.is_empty(),
        "ALLOWLIST disagrees with the handler-macro annotation — fix the macro or \
         the allowlist so they match: {violations:#?}"
    );
}

#[test]
fn report_annotation_distribution() {
    let mut read_only = 0usize;
    let mut mutating = 0usize;
    let mut mutating_idempotent = 0usize;
    let mut destructive = 0usize;
    let mut total = 0usize;
    for entry in inventory::iter::<ToolRegistryEntry>() {
        total += 1;
        match entry.annotation_kind {
            ToolAnnotationKind::ReadOnly => read_only += 1,
            ToolAnnotationKind::Mutating => mutating += 1,
            ToolAnnotationKind::MutatingIdempotent => mutating_idempotent += 1,
            ToolAnnotationKind::Destructive => destructive += 1,
        }
    }
    assert_eq!(
        read_only + mutating + mutating_idempotent + destructive,
        total,
        "annotation kinds must sum to total tool count"
    );
    eprintln!(
        "annotation distribution: read_only={read_only} mutating={mutating} \
         mutating_idempotent={mutating_idempotent} destructive={destructive} total={total}"
    );
}
