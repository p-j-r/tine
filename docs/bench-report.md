# Tine §7 Benchmark & Learning Report

- Fixtures directory: `fixtures` (50 tasks)
- `rustc` + `SimHost` included: `true`

## §7 Target Check

- First-try `tine_check` success: **100.0%** (target `>= 85.0%`: **PASS**)
- Tine VM pass rate: **100.0%** vs best baseline `JS (Node)` (**100.0%**, gap `+0.0pp`, target `<= 5.0pp`: **PASS**)
- Token ratio (Tine vs Bash `eh`): **0.951x** (`<= 1.0x`: **PASS**) | (Tine vs JS): **1.548x** (`<= 1.0x`: **FAIL**)
- Overall §7 target status: **PASS**

## Runner Summary

| Runner | Pass | Pass % | Check Mean (us) | Check p95 (us) | Compile Mean (us) | Run Mean (us) | Run p95 (us) | Mean Bytes | Mean Tokens | Ratio vs JS | Ratio vs Bash |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Tine VM | 50/50 | 100.0% | 3454.1 | 5580 | 93.0 | 140990.5 | 328505 | 1905.9 | 582.9 | 1.548x | 0.951x |
| Tine rustc | 50/50 | 100.0% | - | - | 150043.2 | 131886.9 | 154292 | 1905.9 | 582.9 | 1.548x | 0.951x |
| JS (Node) | 50/50 | 100.0% | - | - | - | 28923.5 | 33460 | 1187.3 | 376.6 | 1.000x | 0.614x |
| Bash (eh) | 50/50 | 100.0% | - | - | - | 139320.9 | 258517 | 1636.1 | 613.2 | 1.628x | 1.000x |

## Per-Category Breakdown

| Category | Tasks | VM | Rustc | JS | Bash | VM Check Mean (us) | VM Run Mean (us) | Mean Fuel | Pure Share % | Mean Tokens (Tine / JS / Bash) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| fanout_audit | 12 | 12/12 | 12/12 | 12/12 | 12/12 | 3022.9 | 1043.8 | 682 | 0.0% | 449.3 / 326.0 / 464.8 |
| triage | 12 | 12/12 | 12/12 | 12/12 | 12/12 | 3703.8 | 1924.2 | 1061 | 0.0% | 644.7 / 429.2 / 681.9 |
| collect_summarize | 12 | 12/12 | 12/12 | 12/12 | 12/12 | 3399.7 | 1751.8 | 907 | 0.0% | 585.9 / 339.1 / 792.7 |
| coordination | 8 | 8/8 | 8/8 | 8/8 | 8/8 | 2782.2 | 688.5 | 405 | 0.0% | 493.1 / 299.5 / 576.5 |
| pure_compute | 6 | 6/6 | 6/6 | 6/6 | 6/6 | 4821.8 | 1164563.3 | 4142590 | 91.5% | 840.2 / 550.5 / 462.5 |

## T7 / Q5 Fuel Profile — `pure_compute` (Tasks 45–50)

| Task | Category | Total Fuel | Pure Fuel | Pure Share % | Max Call Fuel | >=10M/call | >=50% share | Peak Mem (B) | Top Pure Fn |
|---|---|---:|---:|---:|---:|---|---|---:|---|
| task_45_graph_shortest_paths | pure_compute | 1157748 | 1154461 | 99.7% | 1154461 | no | yes | 1795072 | compute_shortest_paths |
| task_46_hash_chain_verify | pure_compute | 69844 | 69102 | 98.9% | 69102 | no | yes | 315705 | verify_and_mine_chain |
| task_47_dp_edit_distance_matrix | pure_compute | 21007795 | 21006746 | 100.0% | 221043 | no | yes | 21848364 | levenshtein_bytes |
| task_48_prime_sieve_checksum | pure_compute | 2340003 | 2339801 | 100.0% | 2339801 | no | yes | 3254030 | sieve_and_checksum |
| task_49_csv_json_cross_join | pure_compute | 63020 | 55090 | 87.4% | 55090 | no | yes | 167601 | cross_join_and_rank |
| task_50_log_clustering | pure_compute | 217128 | 136122 | 62.7% | 136122 | no | yes | 718132 | cluster_and_dedup_logs |

## T7 / Q5 Fuel Profile — All Tasks

| Task | Category | Total Fuel | Pure Fuel | Pure Share % | Max Call Fuel | >=10M/call | >=50% share | Peak Mem (B) | Top Pure Fn |
|---|---|---:|---:|---:|---:|---|---|---:|---|
| task_01_sql_audit | fanout_audit | 565 | 0 | 0.0% | 0 | no | no | 8682 | - |
| task_02_secret_scan | fanout_audit | 823 | 0 | 0.0% | 0 | no | no | 9923 | - |
| task_03_authz_middleware_audit | fanout_audit | 629 | 0 | 0.0% | 0 | no | no | 8062 | - |
| task_04_k8s_manifest_audit | fanout_audit | 788 | 0 | 0.0% | 0 | no | no | 9888 | - |
| task_05_api_breaking_change_audit | fanout_audit | 744 | 0 | 0.0% | 0 | no | no | 9667 | - |
| task_06_iac_terraform_audit | fanout_audit | 567 | 0 | 0.0% | 0 | no | no | 7523 | - |
| task_07_xss_template_audit | fanout_audit | 447 | 0 | 0.0% | 0 | no | no | 5778 | - |
| task_08_dependency_license_audit | fanout_audit | 1021 | 0 | 0.0% | 0 | no | no | 11975 | - |
| task_09_rate_limit_config_audit | fanout_audit | 712 | 0 | 0.0% | 0 | no | no | 8707 | - |
| task_10_pii_logging_audit | fanout_audit | 579 | 0 | 0.0% | 0 | no | no | 7192 | - |
| task_11_dockerfile_hardening_audit | fanout_audit | 754 | 0 | 0.0% | 0 | no | no | 9089 | - |
| task_12_migration_safety_audit | fanout_audit | 555 | 0 | 0.0% | 0 | no | no | 7480 | - |
| task_13_incident_log_triage | triage | 1613 | 0 | 0.0% | 0 | no | no | 12974 | - |
| task_14_github_issue_triage | triage | 1103 | 0 | 0.0% | 0 | no | no | 12223 | - |
| task_15_pr_review_routing | triage | 960 | 0 | 0.0% | 0 | no | no | 10486 | - |
| task_16_ci_failure_triage | triage | 972 | 0 | 0.0% | 0 | no | no | 7221 | - |
| task_17_sentry_stacktrace_triage | triage | 1558 | 0 | 0.0% | 0 | no | no | 12404 | - |
| task_18_support_ticket_triage | triage | 1021 | 0 | 0.0% | 0 | no | no | 9421 | - |
| task_19_cve_alert_triage | triage | 1030 | 0 | 0.0% | 0 | no | no | 13404 | - |
| task_20_flake_test_triage | triage | 1452 | 0 | 0.0% | 0 | no | no | 15209 | - |
| task_21_canary_metric_triage | triage | 682 | 0 | 0.0% | 0 | no | no | 7106 | - |
| task_22_dead_letter_queue_triage | triage | 982 | 0 | 0.0% | 0 | no | no | 9130 | - |
| task_23_lint_warning_triage | triage | 848 | 0 | 0.0% | 0 | no | no | 6882 | - |
| task_24_oom_pod_triage | triage | 511 | 0 | 0.0% | 0 | no | no | 5499 | - |
| task_25_sbom_json_csv_rollup | collect_summarize | 1143 | 0 | 0.0% | 0 | no | no | 10086 | - |
| task_26_csv_sales_reconcile | collect_summarize | 1027 | 0 | 0.0% | 0 | no | no | 8550 | - |
| task_27_regex_access_log_metrics | collect_summarize | 1123 | 0 | 0.0% | 0 | no | no | 7911 | - |
| task_28_config_diff_patch_verify | collect_summarize | 847 | 0 | 0.0% | 0 | no | no | 5097 | - |
| task_29_artifact_hash_manifest | collect_summarize | 1043 | 0 | 0.0% | 0 | no | no | 10016 | - |
| task_30_path_tree_normalizer | collect_summarize | 767 | 0 | 0.0% | 0 | no | no | 4144 | - |
| task_31_release_notes_changelog | collect_summarize | 915 | 0 | 0.0% | 0 | no | no | 6258 | - |
| task_32_schema_drift_detector | collect_summarize | 694 | 0 | 0.0% | 0 | no | no | 6708 | - |
| task_33_env_matrix_merge | collect_summarize | 737 | 0 | 0.0% | 0 | no | no | 5756 | - |
| task_34_test_coverage_rollup | collect_summarize | 922 | 0 | 0.0% | 0 | no | no | 7172 | - |
| task_35_patch_bundle_apply | collect_summarize | 492 | 0 | 0.0% | 0 | no | no | 4048 | - |
| task_36_dedup_snapshot_index | collect_summarize | 1169 | 0 | 0.0% | 0 | no | no | 10799 | - |
| task_37_race_first_verifier | coordination | 484 | 0 | 0.0% | 0 | no | no | 7042 | - |
| task_38_interactive_agent_steer | coordination | 126 | 0 | 0.0% | 0 | no | no | 1845 | - |
| task_39_judge_gated_release | coordination | 345 | 0 | 0.0% | 0 | no | no | 3911 | - |
| task_40_retry_until_tests_pass | coordination | 256 | 0 | 0.0% | 0 | no | no | 3600 | - |
| task_41_transcript_consensus_loop | coordination | 628 | 0 | 0.0% | 0 | no | no | 6649 | - |
| task_42_rand_canary_sample | coordination | 680 | 0 | 0.0% | 0 | no | no | 7964 | - |
| task_43_exec_diff_judge_pipeline | coordination | 264 | 0 | 0.0% | 0 | no | no | 2633 | - |
| task_44_attenuated_worker_swarm | coordination | 459 | 0 | 0.0% | 0 | no | no | 5844 | - |
| task_45_graph_shortest_paths | pure_compute | 1157748 | 1154461 | 99.7% | 1154461 | no | yes | 1795072 | compute_shortest_paths |
| task_46_hash_chain_verify | pure_compute | 69844 | 69102 | 98.9% | 69102 | no | yes | 315705 | verify_and_mine_chain |
| task_47_dp_edit_distance_matrix | pure_compute | 21007795 | 21006746 | 100.0% | 221043 | no | yes | 21848364 | levenshtein_bytes |
| task_48_prime_sieve_checksum | pure_compute | 2340003 | 2339801 | 100.0% | 2339801 | no | yes | 3254030 | sieve_and_checksum |
| task_49_csv_json_cross_join | pure_compute | 63020 | 55090 | 87.4% | 55090 | no | yes | 167601 | cross_join_and_rank |
| task_50_log_clustering | pure_compute | 217128 | 136122 | 62.7% | 136122 | no | yes | 718132 | cluster_and_dedup_logs |

## Per-Task Detail

| Task | Category | VM | Check (us) | VM Run (us) | Fuel | Rustc | Compile (us) | JS | Bash | Tokens (Tine/JS/Bash) | Stdout Parity |
|---|---|---|---:|---:|---:|---|---:|---|---|---|---:|
| task_01_sql_audit | fanout_audit | PASS | 5580 | 2086 | 565 | PASS | 166071 | PASS | PASS | 398/336/514 | MATCH |
| task_02_secret_scan | fanout_audit | PASS | 3153 | 1061 | 823 | PASS | 158377 | PASS | PASS | 553/385/443 | MATCH |
| task_03_authz_middleware_audit | fanout_audit | PASS | 2153 | 764 | 629 | PASS | 132332 | PASS | PASS | 381/329/503 | MATCH |
| task_04_k8s_manifest_audit | fanout_audit | PASS | 3540 | 842 | 788 | PASS | 147848 | PASS | PASS | 538/321/461 | MATCH |
| task_05_api_breaking_change_audit | fanout_audit | PASS | 2891 | 1389 | 744 | PASS | 158448 | PASS | PASS | 490/391/534 | MATCH |
| task_06_iac_terraform_audit | fanout_audit | PASS | 2650 | 709 | 567 | PASS | 129694 | PASS | PASS | 453/273/422 | MATCH |
| task_07_xss_template_audit | fanout_audit | PASS | 2089 | 645 | 447 | PASS | 137749 | PASS | PASS | 348/296/420 | MATCH |
| task_08_dependency_license_audit | fanout_audit | PASS | 3167 | 1770 | 1021 | PASS | 158844 | PASS | PASS | 487/345/535 | MATCH |
| task_09_rate_limit_config_audit | fanout_audit | PASS | 3227 | 859 | 712 | PASS | 160699 | PASS | PASS | 475/285/434 | MATCH |
| task_10_pii_logging_audit | fanout_audit | PASS | 2497 | 702 | 579 | PASS | 135615 | PASS | PASS | 429/358/446 | MATCH |
| task_11_dockerfile_hardening_audit | fanout_audit | PASS | 2980 | 920 | 754 | PASS | 148381 | PASS | PASS | 500/305/450 | MATCH |
| task_12_migration_safety_audit | fanout_audit | PASS | 2348 | 778 | 555 | PASS | 153841 | PASS | PASS | 340/288/415 | MATCH |
| task_13_incident_log_triage | triage | PASS | 3775 | 2576 | 1613 | PASS | 154206 | PASS | PASS | 711/437/736 | MATCH |
| task_14_github_issue_triage | triage | PASS | 4368 | 1906 | 1103 | PASS | 153149 | PASS | PASS | 684/465/740 | MATCH |
| task_15_pr_review_routing | triage | PASS | 4327 | 1789 | 960 | PASS | 165224 | PASS | PASS | 647/427/702 | MATCH |
| task_16_ci_failure_triage | triage | PASS | 3181 | 3034 | 972 | PASS | 143533 | PASS | PASS | 568/464/663 | MATCH |
| task_17_sentry_stacktrace_triage | triage | PASS | 4071 | 3394 | 1558 | PASS | 160668 | PASS | PASS | 755/505/768 | MATCH |
| task_18_support_ticket_triage | triage | PASS | 3768 | 1781 | 1021 | PASS | 164810 | PASS | PASS | 599/476/705 | MATCH |
| task_19_cve_alert_triage | triage | PASS | 3736 | 1194 | 1030 | PASS | 147581 | PASS | PASS | 715/393/629 | MATCH |
| task_20_flake_test_triage | triage | PASS | 3259 | 1590 | 1452 | PASS | 136844 | PASS | PASS | 579/449/742 | MATCH |
| task_21_canary_metric_triage | triage | PASS | 3520 | 1413 | 682 | PASS | 160683 | PASS | PASS | 622/337/526 | MATCH |
| task_22_dead_letter_queue_triage | triage | PASS | 4244 | 946 | 982 | PASS | 161587 | PASS | PASS | 765/413/644 | MATCH |
| task_23_lint_warning_triage | triage | PASS | 3252 | 1890 | 848 | PASS | 141871 | PASS | PASS | 580/410/665 | MATCH |
| task_24_oom_pod_triage | triage | PASS | 2944 | 1577 | 511 | PASS | 147776 | PASS | PASS | 511/375/663 | MATCH |
| task_25_sbom_json_csv_rollup | collect_summarize | PASS | 3381 | 1783 | 1143 | PASS | 156955 | PASS | PASS | 572/297/410 | MATCH |
| task_26_csv_sales_reconcile | collect_summarize | PASS | 3602 | 1447 | 1027 | PASS | 161521 | PASS | PASS | 564/357/453 | MATCH |
| task_27_regex_access_log_metrics | collect_summarize | PASS | 3071 | 2428 | 1123 | PASS | 140564 | PASS | PASS | 564/356/406 | MATCH |
| task_28_config_diff_patch_verify | collect_summarize | PASS | 3310 | 1881 | 847 | PASS | 141186 | PASS | PASS | 600/338/450 | MATCH |
| task_29_artifact_hash_manifest | collect_summarize | PASS | 3427 | 1825 | 1043 | PASS | 148163 | PASS | PASS | 631/276/1370 | MATCH |
| task_30_path_tree_normalizer | collect_summarize | PASS | 3282 | 1247 | 767 | PASS | 160104 | PASS | PASS | 520/363/678 | MATCH |
| task_31_release_notes_changelog | collect_summarize | PASS | 4074 | 2114 | 915 | PASS | 163754 | PASS | PASS | 688/522/492 | MATCH |
| task_32_schema_drift_detector | collect_summarize | PASS | 2957 | 1491 | 694 | PASS | 137397 | PASS | PASS | 583/295/1424 | MATCH |
| task_33_env_matrix_merge | collect_summarize | PASS | 2856 | 1412 | 737 | PASS | 146648 | PASS | PASS | 513/291/338 | MATCH |
| task_34_test_coverage_rollup | collect_summarize | PASS | 3876 | 1762 | 922 | PASS | 164430 | PASS | PASS | 684/421/452 | MATCH |
| task_35_patch_bundle_apply | collect_summarize | PASS | 2698 | 1705 | 492 | PASS | 154146 | PASS | PASS | 404/208/1570 | MATCH |
| task_36_dedup_snapshot_index | collect_summarize | PASS | 4262 | 1927 | 1169 | PASS | 163255 | PASS | PASS | 708/345/1469 | MATCH |
| task_37_race_first_verifier | coordination | PASS | 2745 | 529 | 484 | PASS | 134643 | PASS | PASS | 464/291/543 | MATCH |
| task_38_interactive_agent_steer | coordination | PASS | 1741 | 507 | 126 | PASS | 138258 | PASS | PASS | 265/217/283 | MATCH |
| task_39_judge_gated_release | coordination | PASS | 2611 | 721 | 345 | PASS | 157823 | PASS | PASS | 447/229/305 | MATCH |
| task_40_retry_until_tests_pass | coordination | PASS | 2644 | 324 | 256 | PASS | 138606 | PASS | PASS | 482/320/587 | MATCH |
| task_41_transcript_consensus_loop | coordination | PASS | 3310 | 1480 | 628 | PASS | 151205 | PASS | PASS | 646/358/763 | MATCH |
| task_42_rand_canary_sample | coordination | PASS | 3658 | 662 | 680 | PASS | 158448 | PASS | PASS | 603/341/630 | MATCH |
| task_43_exec_diff_judge_pipeline | coordination | PASS | 2125 | 781 | 264 | PASS | 135148 | PASS | PASS | 424/284/789 | MATCH |
| task_44_attenuated_worker_swarm | coordination | PASS | 3424 | 504 | 459 | PASS | 145775 | PASS | PASS | 614/356/712 | MATCH |
| task_45_graph_shortest_paths | pure_compute | PASS | 6222 | 328505 | 1157748 | PASS | 166095 | PASS | PASS | 1082/676/536 | MATCH |
| task_46_hash_chain_verify | pure_compute | PASS | 3481 | 16775 | 69844 | PASS | 132104 | PASS | PASS | 641/333/336 | MATCH |
| task_47_dp_edit_distance_matrix | pure_compute | PASS | 4284 | 5909596 | 21007795 | PASS | 151341 | PASS | PASS | 717/533/395 | MATCH |
| task_48_prime_sieve_checksum | pure_compute | PASS | 3880 | 640024 | 2340003 | PASS | 150500 | PASS | PASS | 663/483/445 | MATCH |
| task_49_csv_json_cross_join | pure_compute | PASS | 5463 | 23940 | 63020 | PASS | 138609 | PASS | PASS | 931/550/498 | MATCH |
| task_50_log_clustering | pure_compute | PASS | 5601 | 68540 | 217128 | PASS | 139651 | PASS | PASS | 1007/728/565 | MATCH |
