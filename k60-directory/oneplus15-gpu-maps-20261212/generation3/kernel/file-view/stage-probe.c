/* SPDX-License-Identifier: GPL-2.0-only */
/* Reuse the direct-syscall fixture without changing the existing lifecycle gate. */
#define na_main na_existing_probe_main
#define _start na_existing_probe_start
#include "probe.c"
#undef na_main
#undef _start

/* Keep the baseline compilable before the production protocol supports STAGE. */
#define NA_STAGE_TEST_COMMAND _IOW(0xB8, 0x16, struct na_file_view_target)

/** Exercise unpublished staging and the real commit gate using disposable namespaces only. */
long na_main(unsigned long *stack)
{
    struct child reader = {-1, -1, -1}, peer = {-1, -1, -1}, other = {-1, -1, -1};
    long file = -1, shadow = -1, control = -1, space = -1;
    struct file_stat namespace_stat = {0};
    struct na_file_view_status status = {0};
    struct na_file_view_target target, invalid;
    struct na_file_view_rule rule;
    struct sample before = {0}, observation = {0};
    char path[80];
    (void)stack;
    fixture = "/dev/na_file_view_stage_fixture";
    file = call(56, -100, (long)fixture, 0x80000 | 0x40 | 0x80 | 2, 0444, 0, 0);
    check(file >= 0, "create_exclusive_stage_fixture");
    if (file < 0) return 1;
    check(call(64, file, (long)original, 12, 0, 0, 0) == 12, "write_stage_fixture");
    reader = spawn(1, test_uid);
    other = spawn(1, test_uid);
    if (reader.pid > 0) peer = spawn_peer(reader.pid, test_uid);
    check(reader.pid > 0 && peer.pid > 0 && other.pid > 0, "create_shared_and_unrelated_namespaces");
    if (reader.pid < 0 || peer.pid < 0 || other.pid < 0) goto done;
    check(sample_child(reader, &before) && before.count == 12 && same(before.bytes, original, 12),
          "reader_observes_original_before_transaction");
    proc_path(path, reader.pid, "/ns/mnt");
    space = open_read(path);
    control = open_read("/dev/na_file_view");
    shadow = call(279, (long)"na-stage-fixture", 1, 0, 0, 0, 0);
    check(space >= 0 && control >= 0 && shadow >= 0, "open_stage_transaction_descriptors");
    if (space < 0 || control < 0 || shadow < 0) goto done;
    check(!call(80, space, (long)&namespace_stat, 0, 0, 0, 0) &&
          call(64, shadow, (long)replacement, 12, 0, 0, 0) == 12, "prepare_stage_identity_and_content");
    target = (struct na_file_view_target){NA_FILE_VIEW_VERSION, reader.pid, test_uid, space,
        start_ticks(reader.pid), namespace_stat.ino, {0, 0}};
    rule = (struct na_file_view_rule){NA_FILE_VIEW_VERSION, file, shadow, 0};
    check(call(29, control, NA_FILE_VIEW_BIND, (long)&target, 0, 0, 0) == -16,
          "legacy_bind_still_rejects_shared_namespace");
    invalid = target; ++invalid.start_ticks;
    long stale = call(29, control, NA_STAGE_TEST_COMMAND, (long)&invalid, 0, 0, 0);
    check(stale == -116, "stage_checks_exact_start_tick_before_pinning");
    if (stale == -25) { text("STAGE_UNSUPPORTED\n"); goto done; }
    invalid = target; ++invalid.uid;
    check(call(29, control, NA_STAGE_TEST_COMMAND, (long)&invalid, 0, 0, 0) == -116,
          "stage_checks_uid_before_pinning");
    invalid = target; invalid.reserved[0] = 1;
    check(call(29, control, NA_STAGE_TEST_COMMAND, (long)&invalid, 0, 0, 0) == -22,
          "stage_rejects_unknown_request_flags");
    long staged = call(29, control, NA_STAGE_TEST_COMMAND, (long)&target, 0, 0, 0);
    check(!staged, "stage_can_pin_shared_but_unpublished_namespace");
    if (staged) goto done;
    check(!call(29, control, NA_FILE_VIEW_STATUS, (long)&status, 0, 0, 0) && !status.active && !status.rules,
          "stage_is_inactive_before_add");
    check(call(29, control, NA_FILE_VIEW_COMMIT, 0, 0, 0, 0) == -22,
          "stage_cannot_publish_empty_transaction");
    check(!call(29, control, NA_FILE_VIEW_ADD, (long)&rule, 0, 0, 0), "stage_accepts_unpublished_rule");
    check(sample_child(reader, &observation) && same(observation.bytes, original, 12),
          "staged_reader_still_observes_original");
    check(sample_child(peer, &observation) && same(observation.bytes, original, 12),
          "staged_peer_still_observes_original");
    check(call(29, control, NA_FILE_VIEW_COMMIT, 0, 0, 0, 0) == -16,
          "commit_rejects_namespace_still_shared_by_another_process");
    check(!call(29, control, NA_FILE_VIEW_STATUS, (long)&status, 0, 0, 0) && !status.active && status.rules == 1,
          "failed_commit_keeps_rules_unpublished");
    check(sample_child(reader, &observation) && same(observation.bytes, original, 12),
          "failed_commit_does_not_change_reader");
    finish(peer); peer.pid = -1;
    long committed = call(29, control, NA_FILE_VIEW_COMMIT, 0, 0, 0, 0);
    check(!committed, "commit_succeeds_only_after_peer_exits");
    if (committed) goto done;
    check(sample_child(reader, &observation) && same(observation.bytes, replacement, 12) &&
          !observation.map_error && same(observation.mapped, replacement, 12),
          "committed_content_matches_direct_read_and_mapping");
    check(observation.metadata.ino == before.metadata.ino && observation.metadata.dev == before.metadata.dev &&
          observation.mount_lines == before.mount_lines, "transaction_preserves_original_file_identity_and_mounts");
    check(sample_child(other, &observation) && same(observation.bytes, original, 12),
          "unrelated_namespace_retains_original_content");
    check(rejects_transferred_control(control), "unprivileged_control_remains_rejected");
    check(!call(29, control, NA_FILE_VIEW_CLEAR, 0, 0, 0, 0), "clear_retires_committed_stage");
    check(sample_child(reader, &observation) && same(observation.bytes, original, 12),
          "clear_restores_new_reads");
    check(!call(29, control, NA_STAGE_TEST_COMMAND, (long)&target, 0, 0, 0) &&
          !call(29, control, NA_FILE_VIEW_ADD, (long)&rule, 0, 0, 0), "cleared_control_supports_fresh_stage");
    finish(reader); reader.pid = -1;
    check(call(29, control, NA_FILE_VIEW_COMMIT, 0, 0, 0, 0) == -116,
          "owner_exit_before_commit_is_rejected");
    check(!call(29, control, NA_FILE_VIEW_STATUS, (long)&status, 0, 0, 0) && !status.active,
          "owner_exit_never_marks_stage_active");
done:
    if (control >= 0) call(57, control, 0, 0, 0, 0, 0);
    if (space >= 0) call(57, space, 0, 0, 0, 0, 0);
    if (shadow >= 0) call(57, shadow, 0, 0, 0, 0, 0);
    finish(peer); finish(reader); finish(other);
    call(57, file, 0, 0, 0, 0, 0);
    call(35, -100, (long)fixture, 0, 0, 0, 0);
    text(failures ? "RESULT FAIL\n" : "RESULT PASS\n");
    return failures ? 1 : 0;
}

/** Preserve the standalone gate's direct-syscall entry without touching Android framework state. */
__attribute__((naked, noreturn)) void _start(void)
{
    __asm__ volatile("mov x0, sp\nbl na_main\nmov x8, #94\nsvc #0\n");
}
