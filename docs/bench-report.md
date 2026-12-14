# Tine Benchmark & Parity Report

- Fixtures directory: `fixtures` (55 tasks)
- `rustc` + `SimHost` included: `true`

## Target Check

- First-try `tine_check` success: **100.0%** (target `>= 85.0%`: **PASS**)
- Tine VM pass rate: **100.0%** vs `rustc` (**100.0%**, gap `+0.0pp`, target `<= 5.0pp`: **PASS**)
- VM vs `rustc` bit-exact parity: stdout **100.0%**, `work/` **100.0%**
- Overall target status: **PASS**

## Runner Summary

| Runner | Pass | Pass % | Check Mean (us) | Check p95 (us) | Compile Mean (us) | Run Mean (us) | Run p95 (us) | Mean Bytes | Mean Tokens |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Tine VM | 55/55 | 100.0% | 698.0 | 1089 | 39.9 | 13075.2 | 30140 | 1956.3 | 603.9 |
| Tine rustc | 55/55 | 100.0% | - | - | 164588.5 | 132348.6 | 181682 | 1956.3 | 603.9 |

## Per-Category Breakdown

| Category | Tasks | VM | Rustc | VM Check Mean (us) | VM Run Mean (us) | Mean Fuel | Mean Tokens |
|---|---:|---:|---:|---:|---:|---:|---:|
| fanout_audit | 13 | 13/13 | 13/13 | 679.3 | 951.9 | 688 | 457.5 |
| triage | 13 | 13/13 | 13/13 | 719.2 | 1059.6 | 955 | 633.9 |
| collect_summarize | 15 | 15/15 | 15/15 | 670.9 | 941.5 | 915 | 649.4 |
| coordination | 8 | 8/8 | 8/8 | 609.6 | 620.4 | 413 | 530.1 |
| pure_compute | 6 | 6/6 | 6/6 | 878.0 | 112316.5 | 3497400 | 840.2 |

## VM Fuel Profile — `pure_compute` (Tasks 45–50)

| Task | Category | Total Fuel | Max Call Fuel | Peak Mem (B) | Top Fn |
|---|---|---:|---:|---:|---|
| task_45_graph_shortest_paths | pure_compute | 962095 | 959170 | 50208 | compute_shortest_paths |
| task_46_hash_chain_verify | pure_compute | 63933 | 63233 | 65640 | verify_and_mine_chain |
| task_47_dp_edit_distance_matrix | pure_compute | 17818960 | 187588 | 66705 | levenshtein_bytes |
| task_48_prime_sieve_checksum | pure_compute | 1911450 | 1911242 | 1325134 | sieve_and_checksum |
| task_49_csv_json_cross_join | pure_compute | 49463 | 42510 | 70553 | cross_join_and_rank |
| task_50_log_clustering | pure_compute | 178499 | 108910 | 65583 | cluster_and_dedup_logs |

## VM Fuel Profile — All Tasks

| Task | Category | Total Fuel | Max Call Fuel | Peak Mem (B) | Top Fn |
|---|---|---:|---:|---:|---|
| task_01_sql_audit | fanout_audit | 524 | 524 | 8074 | run |
| task_02_secret_scan | fanout_audit | 772 | 772 | 9123 | run |
| task_03_authz_middleware_audit | fanout_audit | 577 | 577 | 7454 | run |
| task_04_k8s_manifest_audit | fanout_audit | 764 | 764 | 9416 | run |
| task_05_api_breaking_change_audit | fanout_audit | 716 | 716 | 9195 | run |
| task_06_iac_terraform_audit | fanout_audit | 544 | 544 | 7051 | run |
| task_07_xss_template_audit | fanout_audit | 414 | 414 | 5306 | run |
| task_08_dependency_license_audit | fanout_audit | 994 | 994 | 11367 | run |
| task_09_rate_limit_config_audit | fanout_audit | 690 | 690 | 8235 | run |
| task_10_pii_logging_audit | fanout_audit | 532 | 532 | 6480 | run |
| task_11_dockerfile_hardening_audit | fanout_audit | 726 | 726 | 8617 | run |
| task_12_migration_safety_audit | fanout_audit | 513 | 513 | 6872 | run |
| task_13_incident_log_triage | triage | 1513 | 1513 | 11742 | run |
| task_14_github_issue_triage | triage | 1064 | 1064 | 11375 | run |
| task_15_pr_review_routing | triage | 907 | 13 | 9582 | __closure_0 |
| task_16_ci_failure_triage | triage | 940 | 940 | 6293 | run |
| task_17_sentry_stacktrace_triage | triage | 1453 | 1453 | 11332 | run |
| task_18_support_ticket_triage | triage | 972 | 12 | 8677 | __closure_1 |
| task_19_cve_alert_triage | triage | 1008 | 1008 | 13004 | run |
| task_20_flake_test_triage | triage | 1298 | 1298 | 13049 | run |
| task_21_canary_metric_triage | triage | 670 | 670 | 6842 | run |
| task_22_dead_letter_queue_triage | triage | 884 | 884 | 8050 | run |
| task_23_lint_warning_triage | triage | 816 | 816 | 6490 | run |
| task_24_oom_pod_triage | triage | 493 | 493 | 5235 | run |
| task_25_sbom_json_csv_rollup | collect_summarize | 1047 | 1047 | 9158 | run |
| task_26_csv_sales_reconcile | collect_summarize | 924 | 10 | 7886 | __closure_0 |
| task_27_regex_access_log_metrics | collect_summarize | 1044 | 9 | 7247 | __closure_0 |
| task_28_config_diff_patch_verify | collect_summarize | 794 | 794 | 4681 | run |
| task_29_artifact_hash_manifest | collect_summarize | 1018 | 4 | 9760 | __closure_0 |
| task_30_path_tree_normalizer | collect_summarize | 722 | 722 | 3792 | run |
| task_31_release_notes_changelog | collect_summarize | 836 | 836 | 5746 | run |
| task_32_schema_drift_detector | collect_summarize | 697 | 697 | 6612 | run |
| task_33_env_matrix_merge | collect_summarize | 674 | 674 | 4972 | run |
| task_34_test_coverage_rollup | collect_summarize | 871 | 10 | 6772 | __closure_0 |
| task_35_patch_bundle_apply | collect_summarize | 488 | 488 | 3952 | run |
| task_36_dedup_snapshot_index | collect_summarize | 1118 | 2 | 10255 | __builtin_wrap::JsonValue::String |
| task_37_race_first_verifier | coordination | 458 | 458 | 6818 | run |
| task_38_interactive_agent_steer | coordination | 126 | 126 | 1845 | run |
| task_39_judge_gated_release | coordination | 376 | 376 | 5981 | run |
| task_40_retry_until_tests_pass | coordination | 263 | 263 | 5307 | run |
| task_41_transcript_consensus_loop | coordination | 681 | 6 | 11114 | __closure_0 |
| task_42_rand_canary_sample | coordination | 648 | 2 | 7372 | __builtin_wrap::JsonValue::String |
| task_43_exec_diff_judge_pipeline | coordination | 289 | 289 | 5018 | run |
| task_44_attenuated_worker_swarm | coordination | 464 | 6 | 6535 | __closure_0 |
| task_45_graph_shortest_paths | pure_compute | 962095 | 959170 | 50208 | compute_shortest_paths |
| task_46_hash_chain_verify | pure_compute | 63933 | 63233 | 65640 | verify_and_mine_chain |
| task_47_dp_edit_distance_matrix | pure_compute | 17818960 | 187588 | 66705 | levenshtein_bytes |
| task_48_prime_sieve_checksum | pure_compute | 1911450 | 1911242 | 1325134 | sieve_and_checksum |
| task_49_csv_json_cross_join | pure_compute | 49463 | 42510 | 70553 | cross_join_and_rank |
| task_50_log_clustering | pure_compute | 178499 | 108910 | 65583 | cluster_and_dedup_logs |
| task_51_numeric_types_and_error | collect_summarize | 928 | 74 | 7101 | parse_pkt |
| task_52_custom_iter_ops_fmt | collect_summarize | 1054 | 43 | 7017 | Vec2::fmt |
| task_53_harmless_attributes | triage | 394 | 18 | 2282 | label |
| task_54_rc_refcell_weak_tree | collect_summarize | 1504 | 14 | 7836 | __closure_2 |
| task_55_async_join_ten_reads | fanout_audit | 1178 | 32 | 11218 | __closure_0 |

## Per-Task Detail

| Task | Category | VM | Check (us) | VM Run (us) | Fuel | Rustc | Compile (us) | Rustc Run (us) | Tokens | Parity |
|---|---|---|---:|---:|---:|---|---:|---:|---:|---:|
| task_01_sql_audit | fanout_audit | PASS | 1848 | 1596 | 524 | PASS | 345308 | 124671 | 398 | MATCH |
| task_02_secret_scan | fanout_audit | PASS | 648 | 606 | 772 | PASS | 152422 | 124151 | 553 | MATCH |
| task_03_authz_middleware_audit | fanout_audit | PASS | 515 | 540 | 577 | PASS | 154086 | 123515 | 381 | MATCH |
| task_04_k8s_manifest_audit | fanout_audit | PASS | 615 | 478 | 764 | PASS | 166173 | 123404 | 538 | MATCH |
| task_05_api_breaking_change_audit | fanout_audit | PASS | 596 | 1113 | 716 | PASS | 168628 | 123785 | 490 | MATCH |
| task_06_iac_terraform_audit | fanout_audit | PASS | 546 | 625 | 544 | PASS | 165596 | 124416 | 453 | MATCH |
| task_07_xss_template_audit | fanout_audit | PASS | 458 | 418 | 414 | PASS | 153987 | 124676 | 348 | MATCH |
| task_08_dependency_license_audit | fanout_audit | PASS | 555 | 1814 | 994 | PASS | 145278 | 122776 | 487 | MATCH |
| task_09_rate_limit_config_audit | fanout_audit | PASS | 527 | 457 | 690 | PASS | 147758 | 125154 | 475 | MATCH |
| task_10_pii_logging_audit | fanout_audit | PASS | 769 | 432 | 532 | PASS | 168323 | 124222 | 429 | MATCH |
| task_11_dockerfile_hardening_audit | fanout_audit | PASS | 594 | 563 | 726 | PASS | 164328 | 124169 | 500 | MATCH |
| task_12_migration_safety_audit | fanout_audit | PASS | 466 | 449 | 513 | PASS | 161609 | 122380 | 340 | MATCH |
| task_13_incident_log_triage | triage | PASS | 755 | 1409 | 1513 | PASS | 190352 | 147637 | 711 | MATCH |
| task_14_github_issue_triage | triage | PASS | 697 | 1231 | 1064 | PASS | 143410 | 121124 | 684 | MATCH |
| task_15_pr_review_routing | triage | PASS | 682 | 1006 | 907 | PASS | 146810 | 123961 | 647 | MATCH |
| task_16_ci_failure_triage | triage | PASS | 772 | 1652 | 940 | PASS | 162958 | 155286 | 568 | MATCH |
| task_17_sentry_stacktrace_triage | triage | PASS | 1089 | 1448 | 1453 | PASS | 178900 | 156407 | 755 | MATCH |
| task_18_support_ticket_triage | triage | PASS | 761 | 1276 | 972 | PASS | 170001 | 123083 | 599 | MATCH |
| task_19_cve_alert_triage | triage | PASS | 724 | 767 | 1008 | PASS | 163748 | 122919 | 715 | MATCH |
| task_20_flake_test_triage | triage | PASS | 667 | 1034 | 1298 | PASS | 155347 | 122175 | 579 | MATCH |
| task_21_canary_metric_triage | triage | PASS | 608 | 923 | 670 | PASS | 139980 | 123387 | 622 | MATCH |
| task_22_dead_letter_queue_triage | triage | PASS | 835 | 690 | 884 | PASS | 165411 | 121982 | 765 | MATCH |
| task_23_lint_warning_triage | triage | PASS | 647 | 757 | 816 | PASS | 172246 | 181682 | 580 | MATCH |
| task_24_oom_pod_triage | triage | PASS | 620 | 1202 | 493 | PASS | 168841 | 123052 | 511 | MATCH |
| task_25_sbom_json_csv_rollup | collect_summarize | PASS | 628 | 1081 | 1047 | PASS | 162613 | 123201 | 572 | MATCH |
| task_26_csv_sales_reconcile | collect_summarize | PASS | 675 | 777 | 924 | PASS | 164778 | 123584 | 564 | MATCH |
| task_27_regex_access_log_metrics | collect_summarize | PASS | 549 | 865 | 1044 | PASS | 150427 | 129639 | 564 | MATCH |
| task_28_config_diff_patch_verify | collect_summarize | PASS | 569 | 1366 | 794 | PASS | 144789 | 126278 | 600 | MATCH |
| task_29_artifact_hash_manifest | collect_summarize | PASS | 783 | 1426 | 1018 | PASS | 156045 | 124250 | 631 | MATCH |
| task_30_path_tree_normalizer | collect_summarize | PASS | 579 | 820 | 722 | PASS | 174151 | 151155 | 520 | MATCH |
| task_31_release_notes_changelog | collect_summarize | PASS | 628 | 935 | 836 | PASS | 176026 | 173786 | 688 | MATCH |
| task_32_schema_drift_detector | collect_summarize | PASS | 626 | 1368 | 697 | PASS | 171460 | 135149 | 583 | MATCH |
| task_33_env_matrix_merge | collect_summarize | PASS | 494 | 621 | 674 | PASS | 145990 | 126294 | 513 | MATCH |
| task_34_test_coverage_rollup | collect_summarize | PASS | 697 | 767 | 871 | PASS | 150901 | 133405 | 684 | MATCH |
| task_35_patch_bundle_apply | collect_summarize | PASS | 450 | 1318 | 488 | PASS | 155992 | 123391 | 404 | MATCH |
| task_36_dedup_snapshot_index | collect_summarize | PASS | 733 | 1272 | 1118 | PASS | 166982 | 123672 | 708 | MATCH |
| task_37_race_first_verifier | coordination | PASS | 624 | 577 | 458 | PASS | 162417 | 134459 | 464 | MATCH |
| task_38_interactive_agent_steer | coordination | PASS | 409 | 389 | 126 | PASS | 153122 | 135595 | 265 | MATCH |
| task_39_judge_gated_release | coordination | PASS | 505 | 867 | 376 | PASS | 159350 | 123665 | 488 | MATCH |
| task_40_retry_until_tests_pass | coordination | PASS | 462 | 201 | 263 | PASS | 150779 | 126323 | 495 | MATCH |
| task_41_transcript_consensus_loop | coordination | PASS | 747 | 1142 | 681 | PASS | 162413 | 123059 | 810 | MATCH |
| task_42_rand_canary_sample | coordination | PASS | 902 | 507 | 648 | PASS | 158376 | 124311 | 603 | MATCH |
| task_43_exec_diff_judge_pipeline | coordination | PASS | 487 | 839 | 289 | PASS | 159323 | 125795 | 466 | MATCH |
| task_44_attenuated_worker_swarm | coordination | PASS | 741 | 441 | 464 | PASS | 174846 | 122709 | 650 | MATCH |
| task_45_graph_shortest_paths | pure_compute | PASS | 1167 | 30140 | 962095 | PASS | 189677 | 203018 | 1082 | MATCH |
| task_46_hash_chain_verify | pure_compute | PASS | 622 | 2392 | 63933 | PASS | 137559 | 134973 | 641 | MATCH |
| task_47_dp_edit_distance_matrix | pure_compute | PASS | 725 | 570499 | 17818960 | PASS | 162436 | 134885 | 717 | MATCH |
| task_48_prime_sieve_checksum | pure_compute | PASS | 661 | 58326 | 1911450 | PASS | 161602 | 125509 | 663 | MATCH |
| task_49_csv_json_cross_join | pure_compute | PASS | 1021 | 3276 | 49463 | PASS | 169962 | 124724 | 931 | MATCH |
| task_50_log_clustering | pure_compute | PASS | 1072 | 9266 | 178499 | PASS | 160334 | 123622 | 1007 | MATCH |
| task_51_numeric_types_and_error | collect_summarize | PASS | 753 | 407 | 928 | PASS | 145375 | 121863 | 710 | MATCH |
| task_52_custom_iter_ops_fmt | collect_summarize | PASS | 945 | 446 | 1054 | PASS | 160105 | 197942 | 1155 | MATCH |
| task_53_harmless_attributes | triage | PASS | 492 | 380 | 394 | PASS | 161233 | 126502 | 505 | MATCH |
| task_54_rc_refcell_weak_tree | collect_summarize | PASS | 955 | 653 | 1504 | PASS | 172664 | 130061 | 845 | MATCH |
| task_55_async_join_ten_reads | fanout_audit | PASS | 694 | 3284 | 1178 | PASS | 179139 | 136342 | 556 | MATCH |
