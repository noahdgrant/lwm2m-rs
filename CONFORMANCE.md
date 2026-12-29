# Conformance

What this project has of LwM2M 1.0.2 and 1.1.1, item by item, and which tests show it.

**This is our own claim.** Nobody else has checked it, and it is no certificate: only [OMA SpecWorks](https://omaspecworks.org) gives those. It is about what is on `main`, which may be more than the last release has.

The specifications list what an implementation has to have in their appendix B, the Static Conformance Requirements. The tables below have every item of these lists, in:

- LwM2M 1.0.2, OMA-TS-LightweightM2M-V1_0_2-20180209-A
- LwM2M 1.1.1, in two parts: Core and Transport

**We do not conform in full.** Some mandatory items are there in part or not at all, and [some rules in the text](#rules-of-the-text-that-we-do-not-meet) are not met.

| | Mandatory: yes | partly | no | Optional: yes | partly | no |
|---|---|---|---|---|---|---|
| Client, LwM2M 1.0.2 | 28 | 2 | 0 | 26 | 2 | 10 |
| Client, Core 1.1.1 | 35 | 2 | 0 | 34 | 1 | 8 |
| Client, Transport 1.1.1 | 3 | 2 | 0 | 8 | 2 | 6 |
| Server, LwM2M 1.0.2 | 34 | 4 | 2 | 5 | 0 | 1 |
| Server, Core 1.1.1 | 45 | 1 | 0 | 11 | 0 | 2 |
| Server, Transport 1.1.1 | 1 | 2 | 2 | 0 | 0 | 0 |
| Bootstrap server, Core 1.1.1 | 1 | 0 | 0 | 0 | 0 | 0 |
| All | 147 | 13 | 4 | 84 | 5 | 27 |

An item that is in the lists of Core and of Transport counts in both. The headings below say where that is so, and an item without a word about it is in Core's. `scripts/check.sh` counts the rows, and fails with the right table when this one differs.

### Which build this is about

The tables are about `lwm2m` with its default features, `client`, `server`, `tokio` and `dtls`, and with `access-control` and `firmware-update`, which are off by default. The totals count these two as there. In other builds:

- Without `dtls`, in `lwm2m` or `lwm2m-tokio`, there is only NoSec. So SEC-001-C-M, SEC-002-S-M, SEC-006-S-M and both BOOT-010 are a no, and all of these are mandatory.
- `lwm2m-embassy`, or the feature `embassy`, has the client only, and that with NoSec only, so SEC-001-C-M and BOOT-010-C-M are a no.
- `lwm2m-client` and `lwm2m-server` by themselves have no sockets and no DTLS: these are the application's then.
- Without `access-control`, SEC-008-C-O and OBJ-003-C-O are a no, and without `firmware-update` OBJ-006-C-O is. All three are optional.

## How to read the tables

- An ID is without the `LwM2M-` in front. Its last letter says whether the item is mandatory (`M`) or optional (`O`), and the one before whether it is for a client (`C`), a server (`S`) or a bootstrap server (`BS`).
- **Yes**: the code has it. **Partly**: it lacks something that the last column names. **No**: it is not there. What is being worked on, and is not on `main`, is a no.
- An optional resource that is not there is no gap: it "MAY be omitted from some or even all Instances" (Core 7.1; 1.0.2, 6.1). The row of its object names it.
- An item is not a yes when we do not meet a rule about it, in the section that the specification names for it. The rule may be about something else in that section, such as another parameter: then the row of that has it. When we differ from the text on purpose and it is still a yes, its row says so.
- The last column has the names of tests, and not all that there are. "No test" is what we have and no test shows. `grep -rn "fn <name>" crates tests` finds one, and `scripts/check.sh` fails when one of them is not there. Those in `tests/interop` run against Eclipse Leshan, the others against our own client or server, or messages in the test.
- "Tokio" is `lwm2m-tokio`, and "Embassy" is `lwm2m-embassy`, which has the client only.

## Client

### Attributes and interfaces

| What | 1.0.2 | 1.1.1 | Have | Shown by |
|---|---|---|---|---|
| Attributes, what they can be attached to, and their characteristics | – | ATTR-001-C-M, ATTR-002-C-M, ATTR-003-C-M | Yes | `attributes_are_kept_where_they_are_written_and_discovered`, `the_nearest_level_sets_an_attribute_and_the_server_object_the_rest`, `each_server_has_attributes_of_its_own` |
| `<PROPERTIES>` attributes: `dim` and `ver` | – | ATTR-004-C-M | Yes | `a_discover_lists_what_there_is`, `a_register_has_the_lifetime_and_the_versions_of_the_objects` |
| `<NOTIFICATION>` attributes | – | ATTR-005-C-M | Yes | `thresholds_and_steps_decide_what_is_a_change`, `pmax_notifies_without_a_change`, `a_pmax_that_is_the_same_as_pmin_counts_in_1_0_only`, `the_evaluation_periods_say_when_to_look`. `gt` and `lt` can be negative too, which the grammar does not have. |
| The operations of each interface, and who starts them | – | INTR-001-C-M | Yes | `our_client_registers_with_leshan_over_ipv4`, `our_client_takes_and_gives_an_instance_in_each_format`, `leshan_observes_our_client_in_each_format`, `leshan_observes_several_paths_in_one_request`, `our_client_is_configured_by_leshan_and_registers_with_leshan`, and for Execute, Discover, Delete and Send `our_client_executes_with_arguments`, `our_client_keeps_attributes_and_is_discovered_with_them`, `our_client_creates_and_deletes_instances`, `leshan_turns_send_on_and_takes_values`. The first has a De-register too. |

### Bootstrap

| What | 1.0.2 | 1.1.1 | Have | Shown by |
|---|---|---|---|---|
| At least one bootstrap mode | BOOT-001-C-M | BOOT-001-C-M | Yes | `a_device_from_the_factory_gets_a_server_to_register_with`, `our_client_is_configured_by_leshan_and_registers_with_leshan` |
| An account of a bootstrap server from the factory | – | BOOT-001a-C-O | Yes | `a_device_from_the_factory_gets_a_server_to_register_with` |
| Factory bootstrap | BOOT-002-C-O | BOOT-002-C-O | Yes | `servers_register_in_their_order_and_those_without_one_at_once`. The application gives the objects their accounts. |
| Bootstrap from a smartcard | BOOT-003-C-O, BOOT-011-C-O, BOOT-012-C-O, BOOT-013-C-O | BOOT-003-C-O, BOOT-011-C-O, BOOT-012-C-O, BOOT-013-C-O | No | No smartcard. |
| Client initiated bootstrap | BOOT-004-C-O | BOOT-004-C-O | Yes | `our_client_is_configured_by_leshan_and_registers_with_leshan`, `a_device_with_only_its_bootstrap_server_is_configured_and_registers`, `the_account_of_the_bootstrap_server_goes_when_its_time_is_over`. After a restart the application [says how much is left](#where-we-differ-on-purpose) of the time of the bootstrap server's account. |
| Server initiated bootstrap in 1.0.2, which the bootstrap server starts | BOOT-005-C-O | – | Yes | `the_bootstrap_server_can_start_once_the_device_lets_it`, `the_bootstrap_server_moves_a_device_that_lets_it_to_another_server`. Off until the application turns it on. Not tested against another implementation. After a restart the application [says how much is left](#where-we-differ-on-purpose) of the time of the bootstrap server's account. |
| Server initiated bootstrap in 1.1.1, which is an Execute of `/1/x/9` | – | BOOT-005-C-O | Yes | `a_server_can_have_the_device_bootstrap`, `a_server_moves_the_device_to_another_with_the_bootstrap_trigger`. Only when the application sets `can_bootstrap`. |
| Bootstrap information of a server | BOOT-006-C-M | BOOT-006-C-M | Yes | `a_device_from_the_factory_gets_a_server_to_register_with`, `credentials_are_what_their_resources_say` |
| Bootstrap information of a bootstrap server | BOOT-007-C-O | BOOT-007-C-O | Yes | `the_bootstrap_server_can_renew_its_own_account`, `a_new_bootstrap_account_takes_the_place_of_the_one_there_is` |
| Taking the bootstrap information that is sent | BOOT-008-C-M | BOOT-008-C-M | Yes | `our_client_is_configured_by_leshan_in_each_format`, `a_resource_is_written_where_it_is_and_where_it_is_not`, `a_bootstrap_server_writes_what_the_others_can_only_read`. `an_object_of_the_application_is_written_made_and_deleted`, `a_bootstrap_can_begin_a_download_and_store_a_package`. What only the device can say [cannot be written](#where-we-differ-on-purpose). An object of the application that takes no writes [has the bootstrap refused](#where-we-differ-on-purpose), and so does not meet this. |
| The bootstrap sequence, in 1.0.2 | BOOT-009-C-M | – | Yes | `a_device_without_servers_bootstraps_and_registers_in_the_order_it_is_given`, `the_bootstrap_server_cannot_start_before_the_device_has_tried_its_accounts`, `a_bootstrap_waits_for_the_hold_off_time`, `a_device_of_1_0_bootstraps_only_when_all_servers_fail`. A device that registers as 1.0 goes by all its servers, unless it has the resource of 1.1 (`/1/x/16`) all the same. |
| The bootstrap sequence, in 1.1.1 | – | BOOT-009-C-M | Yes | `a_device_without_servers_bootstraps_and_registers_in_the_order_it_is_given`, `the_bootstrap_server_cannot_start_before_the_device_has_tried_its_accounts`, `a_bootstrap_waits_for_the_hold_off_time`, `a_failure_makes_the_device_bootstrap_unless_the_server_says_not_to`. 6.1.4 has the same words as 1.0.2, with all servers. But 6.2.1.1 has a resource for each server (`/1/x/16`), which says whether to bootstrap when that one fails, and is true by default. We go by that. |
| Bootstrap security | BOOT-010-C-M | BOOT-010-C-M | Partly | `our_client_is_configured_by_leshan_over_dtls_and_registers_with_the_key_it_got`, `a_server_with_a_key_is_not_reached_without_it`, `a_server_whose_key_a_bootstrap_changes_gets_a_new_connection`. DTLS with a pre-shared key on Tokio. None on Embassy. When a bootstrap writes the instance of the Security object of a server, the endpoint closes the connection to it, and registers over a new one, which on Tokio is a new DTLS session with the new key. An application that uses a `Client` without the endpoint has to do that itself. |
| Bootstrap-Request | BOOT-014-C-O | BOOT-014-C-O | Yes | `the_parameters_are_written_as_each_version_has_them`, `a_request_that_fails_is_tried_again_as_often_as_the_configuration_says` |
| Bootstrap-Finish, -Discover, -Write and -Delete, and in 1.1 -Read | BOOT-015-C-O | BOOT-015-C-O | Yes | `deleting_everything_leaves_the_bootstrap_account_and_what_is_fixed`, `a_delete_of_everything_takes_the_instances_of_all_our_objects_but_the_device`, `leshan_deletes_everything_our_client_has_but_the_device`, `only_the_server_and_the_access_control_objects_can_be_read`, `several_instances_are_written_at_once_and_each_is_replaced`, `the_client_of_this_workspace_says_what_it_has`. `a_delete_of_everything_takes_what_an_application_can_delete`. An object that the application writes is written and deleted with what it has for the servers, or in one go when it is `configurable`. One that cannot delete its instances [keeps them](#where-we-differ-on-purpose). No other implementation has written our Device, Connectivity Monitoring, Location or Connectivity Statistics object in a bootstrap, as Leshan's bootstrap server cannot. |
| Finding and reporting a configuration that is not consistent | BOOT-016-C-O | BOOT-016-C-O | Yes | `a_configuration_that_is_not_consistent_can_be_corrected`, `a_device_of_1_0_with_several_servers_and_no_rights_is_not_consistent` |
| Bootstrap again when one does not finish in time | – | BOOT-017-C-O | Yes | `a_session_that_ends_half_way_changes_nothing_and_is_tried_again`. The EXCHANGE_LIFETIME counts from the last request, and twice of it from the first is the most. |
| No answers to other servers during a bootstrap | – | BOOT-018-C-O | Partly | `other_servers_are_ignored_while_the_bootstrap_server_configures_the_device`. Only in a bootstrap that the bootstrap server started. In one that the device asked for, the others get answers, but for [what would change instances or rights](#where-we-differ-on-purpose). |

### Registration

| What | 1.0.2 | 1.1.1 | Have | Shown by |
|---|---|---|---|---|
| Register | CR-001-C-M | CR-001-C-M | Yes | `it_registers_and_updates_at_the_location_it_is_given`, `our_client_registers_with_leshan_over_ipv4`, `our_client_registers_with_leshan_as_1_0_over_ipv4`. |
| Endpoint Client Name | CR-002-C-M | CR-002-C-M | Yes | `a_register_is_written_as_each_version_has_it`, `only_lwm2m_1_0_requires_the_endpoint_name` |
| Lifetime | CR-003-C-M | CR-003-C-M | Yes | `a_register_has_the_lifetime_and_the_versions_of_the_objects`, `the_server_changes_the_lifetime` |
| LwM2M Version | CR-004-C-M | CR-004-C-M | Yes | `a_register_is_written_as_each_version_has_it` |
| Binding Mode, in 1.0.2 | CR-005-C-M | – | Yes | `each_version_has_its_bindings`, `a_client_registers_with_the_binding_of_the_server_object`, `a_server_of_1_0_turns_queue_mode_on_and_off`, `our_client_of_1_0_takes_and_gives_what_leshan_asks_for`. It is what `/1/x/7` has, without what the device does not support. When it supports nothing of that, which only the application or a bootstrap server can have put there, it is what the application gives. |
| Binding Mode, in 1.1.1 | – | CR-005-C-M | Yes | `each_version_has_its_bindings`, `a_register_is_written_as_each_version_has_it`, `a_binding_of_1_1_is_a_list_that_does_not_change_the_registration`. It is what the device supports, which the application gives, here and for `/3/0/16`. |
| SMS Number | CR-006-C-O | CR-006-C-O | Yes | `a_register_is_written_as_each_version_has_it`. The parameter, not the binding. |
| Objects and Object Instances | CR-007-C-M | CR-007-C-M | Yes | `a_register_has_the_lifetime_and_the_versions_of_the_objects`, `a_large_registration_is_sent_in_blocks`, `a_client_without_a_mandatory_object_is_an_error_that_names_it`, `a_device_without_a_mandatory_object_does_not_start` |
| Update | CR-008-C-M | CR-008-C-M | Yes | `an_update_has_only_what_changed`, `an_instance_is_created_and_the_server_told_of_it` |
| De-register | CR-009-C-O | CR-009-C-O | Yes | `it_deregisters` |
| Bootstrap information of the smartcard at Register and Update | CR-010-C-O | CR-010-C-O | No | No smartcard. |
| No Security object, and no OSCORE object, in the list | CR-0011-C-M | CR-0011-C-M | Yes | `security_objects_are_not_listed` |
| Object versions in the list | CR-0012-C-M | CR-0012-C-M, CR-014-C-M | Yes | `a_register_has_the_lifetime_and_the_versions_of_the_objects` |
| Registration control resources (`/1/x/13` to `/1/x/20`) | – | CR-013-C-O | Yes | `servers_register_in_their_order_and_those_without_one_at_once`, `the_retry_resources_say_when_a_server_has_failed`, `a_failure_makes_the_device_bootstrap_unless_the_server_says_not_to`. After the last attempt it tries again a day later, unless the application turns that off. |

### Device management

| What | 1.0.2 | 1.1.1 | Have | Shown by |
|---|---|---|---|---|
| Read | DMSE-001-C-M | DMSE-001-C-M | Yes | `an_instance_and_an_object_are_read_without_what_cannot_be_read`, `our_client_takes_and_gives_a_value_of_each_type_in_each_format` |
| Discover | DMSE-002-C-M | DMSE-002-C-M | Yes | `a_discover_lists_what_there_is`, `a_discover_of_1_0_has_no_resource_instances`, `our_client_keeps_attributes_and_is_discovered_with_them` |
| Write | DMSE-003-C-M | DMSE-003-C-M | Yes | `a_write_that_is_wrong_changes_nothing`, `an_instance_is_replaced_or_updated`, `our_client_takes_and_gives_an_instance_in_each_format` |
| Write-Attributes | DMSE-004-C-M | DMSE-004-C-M | Yes | `attributes_are_kept_where_they_are_written_and_discovered`, `what_does_not_fit_together_is_refused` |
| `pmin` | DMSE-005-C-O | DMSE-005-C-O | Yes | `a_change_waits_until_pmin_is_over_and_is_sent_then` |
| `pmax` | DMSE-006-C-O | DMSE-006-C-O | Yes | `pmax_notifies_without_a_change`, `a_pmax_that_is_the_same_as_pmin_counts_in_1_0_only` |
| `gt`, `lt` and `st` | DMSE-007-C-O, DMSE-008-C-O, DMSE-009-C-O | DMSE-007-C-O, DMSE-008-C-O, DMSE-009-C-O | Yes | `thresholds_and_steps_decide_what_is_a_change`, `a_step_counts_from_the_last_value_notified` |
| Cancel parameter: an attribute without a value is unset | DMSE-010-C-O | DMSE-010-C-O | Yes | `a_change_sets_unsets_or_keeps_each_attribute`, `attributes_are_kept_where_they_are_written_and_discovered`. Only this is meant as far as we can tell: 6.3.4 (5.4.4 in 1.0.2) has no parameter of that name. |
| Execute, in 1.0.2 | DMSE-011-C-M | – | Yes | `a_resource_is_executed_with_its_arguments`, `an_execute_of_anything_but_a_resource_is_not_allowed`, `our_client_executes_with_arguments` |
| Execute, in 1.1.1 | – | DMSE-011-C-M | Yes | `a_resource_is_executed_with_its_arguments`, `the_arguments_of_an_execute_may_be_in_senml`, `an_execute_of_anything_but_a_resource_is_not_allowed`, `our_client_executes_with_arguments`. How arguments look in SenML we had to [decide ourselves](#where-we-differ-on-purpose). |
| Create | DMSE-012-C-M | DMSE-012-C-M | Yes | `an_instance_is_created_and_the_server_told_of_it`, `a_create_that_is_wrong_creates_nothing`, `our_client_creates_and_deletes_instances`, `a_server_owns_what_it_creates_until_it_is_deleted` |
| Delete | DMSE-013-C-M | DMSE-013-C-M | Yes | `an_instance_is_deleted_and_the_server_told_of_it`, `our_client_creates_and_deletes_instances` |
| Read-Composite | – | DMSE-014-C-O | Yes | `a_composite_read_has_the_values_of_all_its_paths`, `leshan_reads_and_writes_at_several_paths_in_one_request` |
| Write-Composite | – | DMSE-015-C-O | Yes | `a_composite_write_changes_what_it_has_and_nothing_else`, `leshan_reads_and_writes_at_several_paths_in_one_request` |
| Send | – | DMSE-016-C-O | Yes | `values_are_sent_and_the_server_takes_them`, `leshan_turns_send_on_and_takes_values` |

### Information reporting

| What | 1.0.2 | 1.1.1 | Have | Shown by |
|---|---|---|---|---|
| Observe | IR-001-C-M | IR-001-C-M | Yes | `every_kind_of_path_is_observed`, `leshan_observes_our_client_in_each_format` |
| Notify | IR-002-C-M | IR-002-C-M | Yes | `a_change_is_notified_with_the_token_and_the_next_number`, `what_is_due_while_the_server_does_not_acknowledge_is_stored`, `leshan_sets_the_attributes_of_what_it_observes` |
| Cancel Observation | IR-003-C-M | IR-003-C-M | Yes | `a_get_with_the_token_cancels`, `a_reset_ends_an_observation`, `leshan_forgets_an_observation_and_rejects_the_next_notification` |
| Observe-Composite, and its cancel | – | IR-004-C-O, IR-005-C-O | Yes | `leshan_observes_several_paths_in_one_request`, `leshan_gets_what_was_stored_of_several_paths_and_in_blocks`, `each_path_of_a_composite_has_attributes_of_its_own`, `a_composite_observation_leaves_out_what_the_server_may_not_read_until_that_is_all`. One that takes more memory than `max_composite_observations_size` is answered as a Read-Composite, without the Observe option, which tells the server that nothing is observed. A notification leaves out a value that cannot be read at that time, and the client looks again after 30 s: `a_value_that_cannot_be_read_now_does_not_keep_the_others_from_the_server`. |

### Data formats, types and identifiers

| What | 1.0.2 | 1.1.1 | Have | Shown by |
|---|---|---|---|---|
| Plain text | DF-001-C-O | IDT-001-C-O | Yes | `a_resource_is_read_in_the_format_that_is_asked_for`, `our_client_takes_and_gives_a_value_of_each_type_in_each_format` |
| Opaque | DF-002-C-O | IDT-002-C-O | Yes | `our_client_takes_and_gives_a_value_of_each_type_in_each_format` |
| TLV | DF-003-C-M | IDT-003-C-O | Yes | `the_specifications_device_is_the_same_in_every_format`, `our_client_takes_and_gives_an_instance_in_each_format` |
| JSON of 1.0, in a client of 1.0 | DF-004-C-O | – | Yes | `a_client_of_1_0_lists_its_json_and_answers_in_it`, `a_client_of_1_0_takes_its_json`, `our_client_of_1_0_takes_and_gives_what_leshan_asks_for` |
| JSON of 1.0, in a client of 1.1 | – | IDT-004-C-O | No | `a_format_that_does_not_fit_is_not_acceptable`. On purpose: 7.4.5 of Core 1.1.1 forbids it to a client of 1.1, against its own list. |
| CBOR | – | IDT-005-C-O | Yes | `a_resource_is_written_in_each_format`, `our_client_takes_and_gives_a_value_of_each_type_in_each_format` |
| The data types of appendix C | – | IDT-006-C-M | Yes | `our_client_takes_and_gives_a_value_of_each_type_in_each_format`, `a_number_must_be_of_the_type_and_fit`, `an_object_link_is_to_what_is_there_or_to_nothing`, `a_corelnk_to_an_instance_is_to_one_that_is_there`. A link in a Corelnk is checked when it is plainly the path of an instance, as `</9/9>`, and not when it has a host, a query or percent-encoding. |
| A unique client identifier | – | IDT-007-C-M | Yes | `a_register_is_written_as_each_version_has_it`, `a_client_registers_only_under_the_name_of_its_identity`. The application chooses it, and has to choose one of its own for each device. |
| SenML JSON and SenML CBOR | – | IDT-008-C-O | Yes | `the_specifications_device_is_the_same_in_every_format`, `our_client_takes_and_gives_an_instance_in_each_format` |

### Security (1.1.1: in Transport only)

| What | 1.0.2 | 1.1.1 | Have | Shown by |
|---|---|---|---|---|
| At least one key mode | SEC-001-C-M | SEC-001-C-M | Partly | `our_client_talks_with_leshan_over_dtls_and_ipv4`. Pre-shared keys on Tokio. On Embassy there is only NoSec. |
| Pre-shared keys | SEC-002-C-O | SEC-002-C-O | Partly | `a_client_and_a_server_talk_with_each_cipher_suite`, `our_client_talks_with_leshan_over_dtls_and_ipv4`. On Tokio. DTLS on Embassy is being worked on, and not released. |
| Raw public keys | SEC-003-C-O | SEC-003-C-O | No | `an_account_with_a_key_is_supported_when_its_uri_is_secure`. Being worked on, and not released. The Security object can hold them, but the drivers refuse the account. |
| X.509 certificates | SEC-004-C-O | SEC-004-C-O | No | `an_account_with_a_key_is_supported_when_its_uri_is_secure`. The same. |
| NoSec | SEC-005-C-O | SEC-005-C-O | Yes | `a_client_registers_and_deregisters_over_ipv4`, `it_registers_and_its_objects_answer_the_server` |
| UDP channel security | SEC-006-C-O | SEC-006-C-O | Partly | `our_client_talks_with_leshan_over_dtls_and_ipv4`. DTLS 1.2 with pre-shared keys, on Tokio. |
| Smartcard secure channel | SEC-007-C-O, SEC-009-C-O | SEC-007-C-O, SEC-009-C-O | No | No smartcard. |
| Access control | SEC-008-C-O | SEC-008-C-O | Yes | `each_operation_on_an_instance_takes_its_right_and_no_other`, `no_request_gets_to_an_object_without_a_right`, `no_server_gets_a_right_that_nobody_gave_it`, `a_server_is_not_notified_of_what_it_may_not_read_any_more`. With the feature `access-control`. |

### Mechanisms (1.1.1: in Core and in Transport)

| What | 1.0.2 | 1.1.1 | Have | Shown by |
|---|---|---|---|---|
| Queue Mode | MEC-001-C-O | MEC-001-C-O | Yes | `it_may_sleep_some_time_after_the_last_message_until_the_next_update`, `leshan_waits_for_our_client_in_queue_mode` |
| UDP binding | MEC-002-C-M | MEC-002-C-M | Yes | `our_client_registers_with_leshan_over_ipv4`, `our_client_registers_with_leshan_over_ipv6` |
| SMS binding | MEC-003-C-O | MEC-003-C-O | No | No SMS. |

### Objects (1.1.1: in Core and in Transport)

| What | 1.0.2 | 1.1.1 | Have | Shown by |
|---|---|---|---|---|
| Security | OBJ-001-C-M | OBJ-001-C-M | Yes | `credentials_are_what_their_resources_say`, `a_device_from_the_factory_gets_a_server_to_register_with`, `the_account_of_the_bootstrap_server_goes_when_its_time_is_over`, `the_time_goes_on_over_a_restart_when_the_application_says_how_much_is_left`. These are optional, and not there: those for SMS (6 to 9), which we do not have, and those of 1.1.1 for certificates and cipher suites (13 to 16), which are being worked on. The link to an OSCORE object (17) can only say that there is none. |
| Server, in 1.0.2 | OBJ-002-C-M | – | Yes | `the_server_object_is_replaced_whole_or_not_at_all`, `the_server_changes_the_lifetime`, `a_server_that_disables_itself_is_left_alone_for_that_long`, `the_server_triggers_an_update`, `each_trigger_has_its_update`, `a_server_that_disables_itself_over_and_over_is_registered_with_after_each_timeout`, `a_server_can_write_any_lifetime`, `a_server_can_have_the_device_bootstrap_as_often_as_it_wants`, `the_server_object_has_the_last_alert_and_other_servers_are_told`, `a_binding_that_the_device_cannot_work_with_is_refused`. A server can write a Binding (`/1/x/7`) that the device supports, so `U` or `UQ` over UDP, and gets 4.00 for another. A bootstrap server gets 4.06 for one without `U` when it finishes (`a_bootstrap_takes_a_binding_without_udp_from_1_1_on`). Each trigger, Disable and Lifetime counts, unless the application turns on a [protection](#protections-off-by-default). |
| Server, in 1.1.1 | – | OBJ-002-C-M | Partly | The same tests. A Binding (`/1/x/7`) can be any that 1.1.1 has, from a server and in a bootstrap, also without `U`: the client goes on over UDP (`a_binding_of_1_1_is_a_list_that_does_not_change_the_registration`, `a_bootstrap_takes_a_binding_without_udp_from_1_1_on`, `a_device_registers_over_udp_with_a_server_whose_binding_does_not_have_it`). One with the `Q` of 1.0.2 gets 4.00 from a server's Write. The TLS-DTLS Alert Code (11) has only an alert that [ended something](#rules-of-the-text-that-we-do-not-meet), and not each. These are optional, and not there: APN Link (10), as the device picks its network itself, Last Bootstrapped (12), Trigger (21), as there is no SMS, and Preferred Transport (22), as there is only UDP. |
| Access Control | OBJ-003-C-O | OBJ-003-C-O | Yes | `an_owner_manages_the_rights_to_what_it_owns`, `a_bootstrap_server_writes_and_reads_access_rights`, `rights_that_cannot_be_are_refused`. `the_last_rights_go_too_with_what_they_are_about`. With the feature `access-control`. With and without it, a device of 1.0 with several servers has to have instances (1.0.2, 5.2.6, 7.3.1.2.1 and 7.3.1.3): `a_device_of_1_0_with_several_servers_and_no_rights_is_not_consistent`, `with_several_servers_and_no_rights_a_server_of_1_0_creates_nothing`, `leshan_has_to_give_our_client_of_1_0_rights_with_several_servers`. |
| Device | OBJ-004-C-M | OBJ-004-C-M | Yes | `the_device_object_has_what_it_is_given`, `a_server_sets_the_clock_when_the_application_takes_the_time`. The application sets its clock when a server writes the Current Time (`/3/0/13`), or does not let it, which is 4.05. ExtDevInfo (`/3/0/22`), which is optional, is not there: a device with other hardware to tell of has a Device object of its own. |
| Connectivity Monitoring | OBJ-005-C-O | OBJ-005-C-O | Yes | `a_server_sees_of_the_network_what_the_device_knows`, `leshan_reads_and_observes_the_network_of_our_client`. The application gives the values. |
| Firmware Update | OBJ-006-C-O | OBJ-006-C-O | Yes | `a_package_is_stored_piece_by_piece_and_installed`, `leshan_pushes_a_package_of_several_hundred_kib_and_has_it_installed`, `leshan_gives_a_uri_and_our_client_says_how_it_went`. With the feature `firmware-update`. The application stores, checks and installs the package, and fetches it when it gets a URI. It also sees to it that the Firmware Version of the Device object (`/3/0/3`), if it is there, is the new one after an update (1.0.2, E.6). |
| Location | OBJ-007-C-O | OBJ-007-C-O | Yes | `a_server_learns_of_the_location_when_the_device_knows_it`, `leshan_learns_where_our_client_is`. The application gives the values. |
| Connectivity Statistics | OBJ-008-C-O | OBJ-008-C-O | Yes | `a_server_starts_and_stops_the_statistics`, `leshan_starts_and_stops_the_statistics_of_our_client`. The application counts, and stops when the period is over. |
| OSCORE | – | OBJ-009-C-O | No | No OSCORE. |

## Server

LwM2M 1.0.2 has no list of its own for a bootstrap server. Its two bootstrap items for a server are for that one, as are those of 1.1.1.

### Attributes and interfaces

| What | 1.0.2 | 1.1.1 | Have | Shown by |
|---|---|---|---|---|
| Attributes, what they can be attached to, and their characteristics | – | ATTR-001-S-M, ATTR-002-S-M, ATTR-003-S-M | Yes | `a_query_reads_back_as_it_is_written`, `thresholds_are_only_for_resources_and_their_instances`, `leshan_keeps_attributes_and_discovers_them` |
| `<PROPERTIES>` attributes: `dim` and `ver` | – | ATTR-004-S-M | Yes | `leshan_discovers_the_instances_of_a_resource`, `leshan_keeps_attributes_and_discovers_them` |
| `<NOTIFICATION>` attributes | – | ATTR-005-S-M | Yes | `leshan_keeps_attributes_and_discovers_them`, `we_observe_leshans_client`. `gt` and `lt` can be negative too, which the grammar does not have. |
| The operations of each interface, and who starts them | – | INTR-001-S-M | Yes | `leshans_client_registers_with_us_over_ipv4`, `leshan_takes_and_gives_an_instance_in_each_format`, `we_observe_leshans_client`, `we_observe_several_values_of_leshans_client_at_once`, `leshans_client_is_configured_by_us_and_registers_with_us`, and for Execute, Discover, Delete and Send `leshan_executes_with_arguments`, `leshan_keeps_attributes_and_discovers_them`, `leshan_creates_and_deletes_instances`, `leshans_client_sends_us_values`. The first has a De-register too. |

### Bootstrap

| What | 1.0.2 | 1.1.1 | Have | Shown by |
|---|---|---|---|---|
| Server initiated bootstrap in 1.0.2, which the bootstrap server starts | BOOT-005-S-M | – | Partly | `the_server_starts_with_a_client_that_did_not_ask`, `the_bootstrap_server_moves_a_device_that_lets_it_to_another_server`, `a_server_cannot_start_with_a_device_that_has_no_session`. Over DTLS only with a device that has a session with it already. Tested with our own client only. |
| Server initiated bootstrap in 1.1.1, which is an Execute of `/1/x/9` | – | BOOT-005-S-M | Yes | `leshans_client_bootstraps_again_when_we_say_so`, `a_server_moves_the_device_to_another_with_the_bootstrap_trigger` |
| Bootstrap security | BOOT-010-S-M | BOOT-010-S-M | Partly | `leshans_client_is_configured_by_us_over_dtls_and_registers_with_the_key_it_got`, `a_device_gets_only_the_configuration_of_its_identity`. Pre-shared keys only. The specification also wants raw public keys and certificates. |

### Registration

| What | 1.0.2 | 1.1.1 | Have | Shown by |
|---|---|---|---|---|
| Register | CR-001-S-M | CR-001-S-M | Yes | `a_client_stays_registered_until_it_deregisters`, `leshans_client_registers_with_us_over_ipv4`, `a_wrong_register_is_refused` |
| Endpoint Client Name | CR-002-S-M | CR-002-S-M | Yes | `what_leshan_registers_with_is_read`, `who_may_register_is_decided_by_the_access`, `a_client_registers_only_under_the_name_of_its_identity` |
| Lifetime | CR-003-S-M | CR-003-S-M | Yes | `a_registration_ends_when_its_lifetime_and_the_grace_pass` |
| LwM2M Version | CR-004-S-M | CR-004-S-M | Yes | `a_wrong_register_is_refused`, `a_version_1_0_client_registers_and_turns_queue_mode_off` |
| Binding Mode | CR-005-S-M | CR-005-S-M | Yes | `each_version_has_its_bindings`, `an_update_can_turn_queue_mode_on_and_off` |
| SMS Number | CR-006-S-M | CR-006-S-M | Yes | `a_register_is_written_as_each_version_has_it`, `an_update_changes_what_it_has_and_no_more`. The application gets it. There is no SMS binding. |
| Objects and Object Instances | CR-007-S-M | CR-007-S-M | Yes | `what_leshan_sends_is_read_and_written_the_same`, `a_register_in_blocks_registers_with_all_objects`, `an_object_with_a_version_that_cannot_be_read_does_not_stop_a_register_or_an_update` |
| Update | CR-008-S-M | CR-008-S-M | Yes | `an_update_changes_what_it_has_and_no_more`, `only_the_identity_that_registered_updates_and_deregisters` |
| De-register | CR-009-S-M | CR-009-S-M | Yes | `a_client_stays_registered_until_it_deregisters` |
| A client that sends no Update is removed, with its observations | – | CR-010-S-M | Yes | `a_registration_ends_when_its_lifetime_and_the_grace_pass`, `an_observation_ends_with_the_registration`, `leshans_client_expires_when_it_is_killed` |
| Registration control resources (`/1/x/13` to `/1/x/20`) | – | CR-011-S-O | Yes | `a_device_from_the_factory_is_bootstrapped_and_registers_with_its_servers_in_order`. The bootstrap server writes them as any other values. |

### Device management

| What | 1.0.2 | 1.1.1 | Have | Shown by |
|---|---|---|---|---|
| Read | DMSE-001-S-M | DMSE-001-S-M | Yes | `each_operation_is_sent_and_answered_as_the_specification_has_it`, `leshan_takes_and_gives_a_value_of_each_type_in_each_format` |
| Discover | DMSE-002-S-M | DMSE-002-S-M | Yes | `leshan_keeps_attributes_and_discovers_them`, `leshan_discovers_the_instances_of_a_resource`, `a_discover_of_an_object_with_a_version_that_cannot_be_read_has_the_rest` |
| Write | DMSE-003-S-M | DMSE-003-S-M | Yes | `leshan_takes_and_gives_an_instance_in_each_format`, `what_is_written_is_in_the_payload` |
| Write-Attributes | DMSE-004-S-M | DMSE-004-S-M | Yes | `each_operation_is_sent_and_answered_as_the_specification_has_it`, `leshan_keeps_attributes_and_discovers_them` |
| `pmin`, `pmax`, `gt`, `lt` and `st` | DMSE-005-S-M, DMSE-006-S-M, DMSE-007-S-M, DMSE-008-S-M, DMSE-009-S-M | DMSE-005-S-M, DMSE-006-S-M, DMSE-007-S-M, DMSE-008-S-M, DMSE-009-S-M | Yes | `leshan_keeps_attributes_and_discovers_them`, `a_query_reads_back_as_it_is_written` |
| Execute | DMSE-010-S-M | DMSE-010-S-M | Yes | `leshan_executes_with_arguments` |
| Create and Delete | DMSE-011-S-M, DMSE-012-S-M | DMSE-011-S-M, DMSE-012-S-M | Yes | `leshan_creates_and_deletes_instances` |
| Read-Composite and Write-Composite | – | DMSE-013-S-O, DMSE-014-S-O | Yes | `values_of_several_objects_are_read_at_once`, `values_of_several_objects_are_written_at_once`, `leshan_reads_and_writes_values_of_several_objects_at_once` |
| Send | – | DMSE-015-S-O | Yes | `a_client_sends_values_of_what_it_registered`, `leshans_client_sends_us_values`, `a_send_loses_only_the_values_of_objects_with_versions_that_cannot_be_read` |

### Information reporting

| What | 1.0.2 | 1.1.1 | Have | Shown by |
|---|---|---|---|---|
| Observe | IR-001-S-M | IR-001-S-M | Yes | `a_device_is_observed_until_the_application_stops`, `an_object_and_an_instance_are_observed_with_all_their_values`, `we_observe_leshans_client`, and when a client registers again `an_observation_goes_on_with_the_next_registration_and_takes_nothing_of_the_last`, `an_observation_goes_on_when_leshans_client_starts_again`. When a registration has expired, or the client has sent a De-register, its observations have ended, as Core 6.2 has it, and the application has to observe the device again when it is back (`a_device_that_leaves_expires_or_is_removed_is_not_observed_again`). |
| Notify | IR-002-S-M | IR-002-S-M | Yes | `values_have_the_times_the_device_gives`, `notifications_come_once_and_in_order`, `we_observe_leshans_client` |
| Cancel Observation | IR-003-S-M | IR-003-S-M | Yes | `a_device_is_observed_until_the_application_stops`, `an_observation_is_cancelled_with_its_token`, `we_observe_leshans_client` |
| Observe-Composite, and its cancel | – | IR-004-S-O, IR-005-S-O | Yes | `we_observe_several_values_of_leshans_client_at_once`, `our_server_observes_several_objects_of_our_client_at_once`, `values_are_never_put_together_from_two`. One at a time for each device. Values that come in blocks need a device that sends an ETag option, or there is an error in their place. |

### Data formats, types and identifiers

| What | 1.0.2 | 1.1.1 | Have | Shown by |
|---|---|---|---|---|
| Plain text | DF-001-S-M | IDT-001-S-M | Yes | `leshan_takes_and_gives_a_value_of_each_type_in_each_format` |
| Opaque | DF-002-S-M | IDT-002-S-M | Yes | `leshan_takes_and_gives_a_value_of_each_type_in_each_format` |
| TLV | DF-003-S-M | IDT-003-S-M | Yes | `leshan_takes_and_gives_an_instance_in_each_format` |
| JSON of 1.0 | DF-004-S-M | IDT-004-S-M | Yes | `leshan_takes_and_gives_the_json_of_1_0`, `a_device_of_1_0_may_answer_in_its_json` |
| CBOR | – | IDT-005-S-M | Yes | `leshan_takes_and_gives_a_value_of_each_type_in_each_format` |
| The data types of appendix C | – | IDT-006-S-M | Yes | `leshan_takes_and_gives_a_value_of_each_type_in_each_format` |
| A unique client identifier | – | IDT-007-S-M | Yes | `a_second_register_replaces_the_first_also_from_another_address`, `a_client_registers_only_under_the_name_of_its_identity` |
| SenML JSON and SenML CBOR | – | IDT-008-S-M | Yes | `leshan_takes_and_gives_an_instance_in_each_format` |

### Security (1.1.1: in Transport only)

| What | 1.0.2 | 1.1.1 | Have | Shown by |
|---|---|---|---|---|
| Pre-shared keys | SEC-002-S-M | SEC-002-S-M | Partly | `leshans_client_registers_with_us_over_dtls_and_ipv4`, `a_client_and_a_server_talk_with_each_cipher_suite`. Without TLS_PSK_WITH_AES_128_CBC_SHA256, which a server has to have too. |
| Raw public keys | SEC-003-S-M | SEC-003-S-M | No | Being worked on, and not released. |
| X.509 certificates | SEC-004-S-M | SEC-004-S-M | No | The same. |
| NoSec | SEC-005-S-M | SEC-005-S-M | Yes | `leshans_client_registers_with_us_over_ipv4`, `a_name_from_an_address_it_may_not_come_from_is_refused`, `a_device_is_bootstrapped_only_from_an_address_of_its_name`. The library cannot know what the network has authenticated, so a server and a bootstrap server over UDP are not made until the application chooses: a `NamesByAddress`, which says what names may come from what addresses and has the endpoint name compared with that, or `AnyNameFromAnywhere`, which compares nothing. The second is for tests and for a network that authenticates nobody, as 1.0.2 (7.1.10) allows for. 1.1.1 does not. |
| UDP channel security | SEC-006-S-M | SEC-006-S-M | Partly | `leshans_client_registers_with_us_over_dtls_and_ipv4`. DTLS 1.2 with pre-shared keys. |

### Mechanisms (1.1.1: in Core only)

| What | 1.0.2 | 1.1.1 | Have | Shown by |
|---|---|---|---|---|
| Queue Mode | MEC-001-S-M | MEC-001-S-M | Yes | `requests_wait_for_a_device_that_sleeps_and_go_in_order`, `what_waits_goes_only_to_the_client_it_is_for`, `requests_wait_for_leshans_client_in_queue_mode`. The next request waits for the response to the one before (`a_request_waits_for_the_answer_to_the_one_before_it`, and [how long when it never comes](#questions-of-reading)). |
| UDP binding | MEC-002-S-M | MEC-002-S-M | Yes | `leshans_client_registers_with_us_over_ipv4`, `leshans_client_registers_with_us_over_ipv6` |
| SMS binding | MEC-003-S-O | MEC-003-S-O | No | No SMS. |

### Objects (1.1.1: in Core only)

| What | 1.0.2 | 1.1.1 | Have | Shown by |
|---|---|---|---|---|
| Security | OBJ-001-S-M | OBJ-001-S-M | Yes | `the_account_of_a_server_is_written_whole_in_the_format_the_client_prefers`. The bootstrap server writes it. |
| Server | OBJ-002-S-M | OBJ-002-S-M | Yes | `the_account_of_a_server_is_written_whole_in_the_format_the_client_prefers`, `each_operation_is_sent_and_answered_as_the_specification_has_it` |
| Device | OBJ-004-S-M | OBJ-004-S-M | Yes | `each_operation_is_sent_and_answered_as_the_specification_has_it`, `the_types_of_values_come_from_the_model` |
| Access Control, Connectivity Monitoring, Location, Connectivity Statistics | OBJ-003-S-O, OBJ-005-S-O, OBJ-007-S-O, OBJ-008-S-O | OBJ-003-S-O, OBJ-005-S-O, OBJ-007-S-O, OBJ-008-S-O | Yes | No test. The server takes any object, and knows the types of the resources of these. No test shows it with them. |
| Firmware Update | OBJ-006-S-O | OBJ-006-S-O | Yes | `a_push_ends_when_a_bootstrap_takes_its_server_away_or_the_endpoint_ends`, `a_package_goes_to_the_bootloader_whatever_the_time_it_takes`. The application writes the Package URI (`/5/0/1`), so it is the one that must not send a URI with a protocol that the client does not have, which the client says in `/5/0/8` (Core E.6). |
| OSCORE | – | OBJ-009-S-O | No | No OSCORE. |

## Bootstrap server

| What | 1.0.2 | 1.1.1 | Have | Shown by |
|---|---|---|---|---|
| Client initiated bootstrap | – | BOOT-001-BS-M | Yes | `a_client_is_configured_in_order_and_each_step_waits_for_the_one_before`, `leshans_client_is_configured_by_us_and_registers_with_us` |

## Rules of the text that we do not meet

The text of the specifications has more rules than appendix B. These are the MUSTs that apply to what we have, and that we know we do not meet, or not in full, and one that says "has to". There may be more. "Core" and "Transport" are of 1.1.1.

### Client

| Section | The rule | What we do |
|---|---|---|
| Transport 5.1; 1.0.2, 7.1.1 | A client authenticates its server, and encrypts what it sends | Only on Tokio, with DTLS. On Embassy all is sent in the clear, also the keys that a bootstrap server gives |
| Core E.2 | The TLS-DTLS Alert Code (`/1/x/11`), when it is there, has the most recent alert that came from the server | It has the last that ended a session or a handshake. One that ends nothing, such as a warning, is not in it: `dimpl`, the DTLS library, does not say that it came. Nor is a forged one that comes before a handshake that succeeds |

### Server and bootstrap server

| Section | The rule | What we do |
|---|---|---|
| Transport 5.2.8.1; 1.0.2, 7.1.7 | A server has the cipher suites TLS_PSK_WITH_AES_128_CCM_8 and TLS_PSK_WITH_AES_128_CBC_SHA256 | Only the first of the two, and TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256. A device that has only the one with CBC cannot connect. The specification itself tells clients not to use it |
| Transport 5.2.4; 1.0.2, 7.1.4 | A bootstrap server takes pre-shared keys, raw public keys and certificates | Pre-shared keys only |
| 1.0.2, 5.2.3.4 and 5.2.5 | A bootstrap server can start a bootstrap, over a secure session | Over DTLS only with a device that has a session with it (`a_server_cannot_start_with_a_device_that_has_no_session`) |

### Client and server

No item of the lists is about CoAP itself, which both MUST support (Transport 6.1), so these rules change no row above.

| Section | The rule | What we do |
|---|---|---|
| RFC 5246, 7.2.2 | Who meets a condition that is a fatal alert sends that alert before it ends the DTLS session | A handshake that fails ends without one, on both sides, such as when there is no common cipher suite or the Finished of the peer is wrong. `dimpl`, the DTLS library, sends none then |

### Not tested

- That an alert of another DTLS implementation has the effect that the table in 5.2.9 of Transport gives it. Leshan's server sends none when it does not know the identity or has another key: it answers nothing, as ours. So a device with wrong credentials then bootstraps only once all attempts have failed. The alerts in the tests are made by hand: `an_alert_is_why_a_handshake_failed_but_does_not_end_it`, `a_device_whose_server_does_not_know_its_key_gets_another_from_the_bootstrap_server`. An encrypted one that ends a session was tested without a network only (`an_alert_is_found_in_the_error_of_a_session_and_in_a_datagram`), but for the one that says that the session is over (`a_server_that_closes_the_session_has_sent_an_alert_too`).
- That a device on Tokio notices a new IP address on macOS and Windows. A client without DTLS has to register again then (Transport 6.4.3; 1.0.2, 8.2.4), and ours does, over DTLS too: `a_device_with_a_new_address_registers_again`, `a_device_with_a_new_address_registers_again_in_a_new_session`, and on Embassy `a_new_address_registers_again`. In the tests on Tokio, which run on Linux, the test says which address the system picks. It notices within 30 seconds, or when it next sends. It cannot see an address that a NAT gives it, and finds that out when its next Update gets no answer.
- That the new connection to a server whose key a bootstrap has changed is a new DTLS session. The test of the new connection has no network.
- The Echo option with an implementation that uses it. Leshan 2.0.0-M18 does not: a client of ours that asks for it answers each Write, Execute, Create and Delete of Leshan's server with 4.01 (`leshan_does_not_send_the_echo_option_it_is_asked_for`), and Leshan's client cannot register or bootstrap with a server of ours that asks for it (`leshans_client_cannot_register_with_us_when_we_ask_for_the_echo_option`, `leshans_client_cannot_bootstrap_with_us_when_we_ask_for_the_echo_option`). Between our own client and servers it works in both directions (`our_client_and_our_server_can_both_ask_for_the_echo_option`).
- Bootstrap that a bootstrap server starts, with an implementation that is not ours. Leshan does not have it.
- That a bootstrap server that is not ours can write the Device, Connectivity Monitoring, Location and Connectivity Statistics objects of our client. Leshan's writes none of them.
- That our server can write the Access Control, Connectivity Monitoring, Location and Connectivity Statistics objects of a device.

## Where we differ on purpose

| Section | What the specification has | What we do, and why |
|---|---|---|
| Core 7.4.5 and B.1 | The list has the JSON of 1.0 as optional for a client. The text says that a client of 1.1 must not use it | A client that registers as 1.1 refuses it (4.06 or 4.15), as the text says. One that registers as 1.0 has it. The list says optional, so no MUST is broken |
| Core 6.3.5 | The arguments of an Execute may be in SenML, and nothing says how they look in it. 1.2 has only plain text again | Our client takes each as an instance of the resource, with the digit as its ID: `[{"bn":"/3/0/4/","n":"0","vs":"a"},{"n":"5"}]` is `0='a',5` (`the_arguments_of_an_execute_may_be_in_senml`). We know of no other implementation that sends any, and our server sends plain text. No MUST is broken: the text says that they may be in SenML, and not how |
| Transport 6.7 | A Register with a parameter that the server does not know may get 4.00 | Our server skips it. Other implementations send parameters of their own, as Leshan's client can (`what_leshan_registers_with_is_read`). No MUST is broken, as it is only that it may |
| Transport 5.7 | A client and a server can verify that an operation is fresh, for which they should have the Echo option | They can, once the application sets `fresh_within`, so no MUST is broken. It is off by default: a peer that does not know the option can then do nothing of this. A client does it for a Write, a Write-Composite, an Execute, a Create and a Delete (`what_changes_something_is_done_only_with_an_echo_option_when_that_is_turned_on`), and for a Bootstrap-Write, a Bootstrap-Delete and a Bootstrap-Finish (`what_a_bootstrap_server_changes_is_done_only_with_an_echo_option_when_that_is_turned_on`). A server does it for a Register, an Update, a De-register and a Send (`what_a_client_asks_is_done_only_with_an_echo_option_when_that_is_turned_on`), and a bootstrap server for a Bootstrap-Request (`a_bootstrap_request_counts_only_with_an_echo_option_when_that_is_turned_on`). A request in blocks shows it with its first block and with its last, which has it done, so it is not done later than that time either (`a_register_whose_last_block_is_held_back_does_not_register_again`, `a_large_write_whose_last_block_is_held_back_is_not_done`). The blocks between are not checked: one that is late only fills in a body that is not done without the last, but an object that takes a firmware package in pieces gets it. When the blocks take longer than the time set, our side sends the last once more with a new value, and a peer that does not may never get a large body through. While it is off, someone on the path who holds back such a request can deliver it later, for as long as the DTLS session lasts and its window allows |
| Transport 5.6 and 5.7 | The Echo and Request-Tag options are those of draft-ietf-core-echo-request-tag-02, of June 2018, which gives them no numbers yet, and an Echo value 4 to 40 bytes | We go by RFC 9175, which the draft became: Echo is option 252, with 1 to 40 bytes, and Request-Tag is option 292. No MUST is broken: without OSCORE, which we do not have, both options are only a SHOULD |
| Core 5.2.2 and 5.2.3 | What is about an object or a resource that is not supported is silently ignored, when possible | A resource that is not known is left out of a Write of an instance and of a Create. A request for one that is not there, or for such an object, gets 4.04, so that the server knows, as table 6.7 of Transport has it. The text says "when possible", and the table has a code for it, so we take the table. Our server ignores the values in a Send of a registered object whose version it cannot read, and takes the others (`a_send_loses_only_the_values_of_objects_with_versions_that_cannot_be_read`). One with a value of an instance that is not registered gets 4.04, and nothing of it is taken |
| Core 5.1.2 | The grammar of `gt` and `lt` has no sign | We take and send negative numbers. A temperature can be below zero. No MUST is broken: all that the grammar allows is taken |
| Transport 6.4.4 | Two of its examples have no notification when a value goes back over a threshold: from 48 to 42 with `gt=45`, and from 17 to 24 with `lt=20` | Our client notifies the server when the value crosses `gt` or `lt` in either direction (`thresholds_and_steps_decide_what_is_a_change`). Core 5.1.2 has it so, "each time the Observed Resource value crosses this threshold", and so do the examples of 1.0.2 (8.2.5). No MUST is broken: the examples contradict the rule, and we take the rule |
| Core, table C.-2 | A Time in CBOR and SenML CBOR is a date and time as a string | We write the seconds as a number, as the specification's own example of SenML CBOR does (Core 7.4.6), and read both. The table and the example contradict each other (`an_object_link_and_a_time_are_read_in_each_form_senml_has`) |
| Core 6.4.2 and 8.2.2 | A notification is sent when its conditions are met, and one of an object or an instance has all its resources that can be read | When an object cannot say one of them now, the server is notified without it, rather than not at all: a value that is not there cannot be sent, and the notification has to be (`a_notification_of_an_instance_or_object_leaves_out_what_cannot_be_read_now`). The client asks for it again each half a minute, and notifies the server once it is there. A Read, and the request to observe, are refused, as the server sees that (`an_instance_is_not_observed_when_one_of_its_values_cannot_be_read`) |
| Core 6.2.1.1 | A client gives up on a server when all its attempts have failed | It tries again after a day, so that an outage does not lose the server for good. `last_resort` in the configuration turns that off. No MUST is broken: the text does not say that a client may never try again |
| Core 6.1.4 and 6.2.1.1 | A device bootstraps when its registration fails, and nothing says how soon after the last bootstrap | A bootstrap that the device starts by itself waits for 15 minutes after the last one, and that doubles up to a day while it does not help (`bootstrap_pause`). No MUST is broken. What a server triggers does not wait |
| Core 6.1.3.3 and E.1; 1.0.2, 5.2.3.3 and 5.2.3.4 | A client purges the account of its bootstrap server after the time in `/0/x/12` | It does, also when the device has no other account (`the_account_of_the_bootstrap_server_goes_also_when_there_is_no_other`), and has the application store it (`the_account_of_the_bootstrap_server_goes_by_itself_and_that_is_stored`). The state machine `Bootstrap` does by itself too (`a_bootstrap_by_itself_deletes_the_account_of_its_server_in_time`). The `Bootstrap` of Tokio and of Embassy is over before the time is, and gives the objects back: the application then has to call `purge_account`. How long a restart took only the application can know, so it says how much is left, with `keep_account_for` (`after_a_restart_the_account_goes_when_the_application_says`). If it does not, the whole time begins again once a server has accepted the device (`after_a_restart_the_time_begins_once_a_server_has_accepted_the_device`) |
| Core 6.1.4 | A device bootstraps when it can register with none of its servers | It does so when one of them has failed. That is what `/1/x/16` says, which is for each server and true by default (6.2.1.1). Set to false for a server, that one is no reason to bootstrap. The two sections contradict each other, and we take the one that has a resource for it. A device of 1.0, which has no such resource, goes by all of them |
| Transport 5.2.9 | After some DTLS alerts a client cannot recover by itself | It goes to its bootstrap server, where `/1/x/16` allows it, and goes on trying with the credentials that it has (`an_alert_about_the_credentials_never_ends_the_attempts`). Before a handshake is done anyone can forge an alert. So one that is not encrypted does not end the handshake, which goes on for its 60 seconds (`nobody_can_stop_a_handshake_with_a_forged_alert`), and alerts do not make bootstraps more frequent than their limits (`alerts_that_somebody_forges_change_neither_the_accounts_nor_the_attempts`). A forged one in an outage can still have the device bootstrap sooner, and a server whose account that writes again waits for its Initial Registration Delay (`a_bootstrap_after_a_forged_alert_costs_what_any_does`). No MUST is broken: the table recommends |
| 1.0.2, 5.2.3.4 | A bootstrap server may configure a device that did not ask | Our client takes that only when the application turns on `listen`, as someone who can forge a message could do it too. No MUST is broken: for a client this mode is optional (BOOT-005-C-O) |
| Core 6.1.7.6; 1.0.2, 5.2.7.5 | A Delete of everything removes all instances but the Device object and the bootstrap server's own account | It does, and the objects of this project do that. An object of the application does it with its own `delete`, which each has to have (`a_delete_of_everything_takes_what_an_application_can_delete`). Nothing but the application can take the instance away. **One that refuses breaks the MUST.** The Bootstrap-Delete itself gets 2.02, as nothing is done before the end. Then the Bootstrap-Finish gets 4.06 when the instance is still there, whatever the object said, unless it was written again (`a_bootstrap_server_is_told_that_an_object_of_the_application_has_not_deleted_an_instance`, `an_instance_that_is_still_there_after_a_delete_is_not_consistent_whatever_the_object_says`). What other objects of the application have deleted before that stays deleted, and the accounts and rights are as they were (`what_other_objects_of_the_application_have_deleted_before_one_refuses_stays_deleted`). The documentation of `Object` says so to who writes one |
| Core 6.1.7.5; 1.0.2, 5.2.7.4 | A client writes the value of a Bootstrap-Write whatever is there. Only optional resources that it does not support are ignored | What only the device can say cannot be written, such as what a sensor measures, the serial number of the hardware or the state of an update. The text has nothing for that. A write of such a resource gets 4.00, the only error that table 6.4.2 of Transport has for it, and so does one of an instance with it when it is mandatory. An optional one is left out, as one that the device does not support (`a_bootstrap_server_sets_the_clock_but_not_what_only_the_device_knows`). It is what an object marks as `fixed` and no server can write either, and in an object of the application that is not `configurable` what the servers can only read. **An object of the application takes a write with its own `write`, `replace` and `create`. One that has none, or refuses a value, breaks the MUST.** The bootstrap server is not told that it is written: the Bootstrap-Finish gets 4.06 (`what_an_object_of_the_application_does_not_take_is_not_consistent`, `a_bootstrap_server_is_told_that_an_object_of_the_application_has_not_taken_a_write`). It gets it too for a firmware package that the device cannot take (`a_package_that_the_device_cannot_take_is_not_consistent`). The time is what only the device can say when the device cannot set its clock (`a_time_that_the_device_cannot_set_is_refused_and_the_bootstrap_goes_on`). There is one case where nobody is told: the function of the application that sets the clock fails, after the bootstrap is accepted. An object of the application that has no `replace` keeps the values that a write of the instance leaves out (`a_write_that_leaves_a_value_out_is_done_also_when_the_object_cannot_clear_it`). One with accounts or rights (0, 1, 2 and 21) has to be `configurable`, or a write to it gets 4.00. The resources of Device and Connectivity Monitoring that a write of the instance leaves out stay as they were, as the device knows them itself |
| 1.0.2 and 1.1.1 | No limits to what a peer can send | There are limits to sizes and counts, so that nobody can fill the memory. What is over one is refused, with 4.13 for a body, or 5.00 for attributes at too many paths. The configuration sets most of them. The text says nothing of how much a device has to take, so to refuse what a peer sends breaks no MUST. The one of 17 entries is no limit to those that the client has to add itself, for a new owner (`an_owner_that_the_text_puts_there_gets_its_rights_also_when_there_are_as_many_as_can_be_written`). These go with the account of their server (`rights_do_not_grow_with_each_bootstrap`), but not when that was written in the same bootstrap and another took its place without a Delete. So a bootstrap server can have them add up over many bootstraps, until `max_stored_size` ends it.<br>These are the main ones that are constants. In a client: 16 accounts, 17 entries that a peer writes to the rights to an instance (a bootstrap server can write those of servers with an account on top, up to 34 in all), 255 bytes for the URI of a server or a package and for a text that a bootstrap server writes, 64 for the UTC offset and the time zone of the Device object, whoever writes them, and 512 for the location that a server gives at a Register. In both: 16 levels in a field of SenML CBOR that is not known. With DTLS: 1024 bytes for an identity and 256 for a key, where Transport 5.2.8.1 asks for 128 and 64, and for what a client sends in a handshake 2048 bytes and 3 records in a datagram, and 16 KiB in all |

Some rules contradict each other, and we had to take one:

- When the server that owns an instance deletes it, the rights to it MUST go (Core 8.1.2.2). That can be the last there are, and then access control is off. But 8.1.3 says that this is only changed in a bootstrap. We go by 8.1.2.2 (`the_last_rights_go_too_with_what_they_are_about`). It has nothing for another server that has the right to delete. Then the rights go too, but never the last ones, so that no server opens the device with what it does not own (`a_server_that_does_not_own_the_last_rights_cannot_take_them_away`).
- When a bootstrap server deletes the account of a server, what that server owns and nobody else can get to MUST go, with the instance (Transport 5.2.5, point 2). There is no word on objects with a single instance. We delete those too. That is also so for an instance of the Server object (1). When it is that of another server, that has an account without it then, and the Bootstrap-Finish gets 4.06 until the bootstrap server writes it again (`an_account_that_only_a_deleted_server_could_get_to_goes_and_has_to_be_written_again`). Of the objects 0 and 21 none goes, whatever the rights say, as no server can access them (Core E.1 and E.9). So the last rights do not go with an account either when they are to one of these (`rights_to_what_no_server_can_get_to_do_not_open_the_device_as_the_last`). The Device object (3) stays, as no Delete affects it (Core 6.1.7.6), and only the rights to it go. An account that is written again starts without these rights, as the text says this of the Bootstrap-Delete.
- That is also so for an instance of the Access Control object (2), as the text makes no exception, when no other server owns it. The owner in it can always read and write it (Core 8.1.2.2 and E.3), so with another owner it stays (`the_last_rights_stay_when_another_server_owns_them_whoever_had_rights_to_them`, `a_server_still_manages_the_rights_that_it_owns_when_one_that_had_rights_to_them_is_deleted`). An owner without an account counts too, but not one whose account goes in the same Delete. With one that goes, go the rights that it holds, also those of other servers. **So a server can lose its access to something because another server's account is deleted, and neither it nor the bootstrap server is told** (`a_server_loses_its_rights_when_only_a_deleted_one_could_get_to_them`). What these rights were about stays, but no server has access to it then (Core 8.2.1) until a bootstrap server writes new rights. If no rights are left at all, each server has all (`the_last_rights_can_go_as_what_a_deleted_server_had_rights_to_unless_they_are_kept`). Such an instance can itself be about another one. We go by the rights that there are when the Delete comes, so the result does not depend on the IDs (`rights_to_rights_go_in_a_chain_whatever_their_ids_are`). For the same reason it can depend on which of two accounts is deleted first, where that changes who has access to what the second is about (`the_order_of_the_deletes_counts_where_the_text_has_the_first_change_who_has_access`). `keep_rights` is against all of this.
- The rights of that server MUST go too where others can get to the instance (point 3). Where the default gives more than these did, **the server gets more than it had once its account is written again** (`a_server_with_less_than_the_default_gets_the_default_by_a_new_account`). Point 3 is only about an instance that the server can access. So a server that is refused everything stays refused (`a_server_that_was_refused_everything_gets_nothing_by_a_new_account`).
- A client MUST write what a Bootstrap-Write has (Core 6.1.7.5). When the bootstrap server then deletes the account of the only server that can get to it, point 2 has it deleted. We keep what was written in the same bootstrap, as it is for the account that is written next (`what_a_bootstrap_server_has_written_does_not_go_with_an_account_that_it_deletes_then`). That goes for each resource: an owner that was not written changes, also when the rights were (`an_owner_that_was_not_written_goes_though_the_rights_were`). And it does not go for an account that the bootstrap server has itself written before it deletes it: all that it wrote for that one goes, as the text has it (`what_is_written_for_an_account_goes_when_the_bootstrap_server_deletes_that_too`).

Where the text says nothing of rights, we do what keeps a device closed:

- A server is replaced by a write, without a Bootstrap-Delete. Its rights go at the end, and never the last ones: the Bootstrap-Finish gets 4.06 then (`a_server_that_is_replaced_without_a_delete_does_not_open_the_device`). What only it could get to goes too, but only of an object that is `configurable` and can have several instances, and not what was written (`a_server_that_is_replaced_without_a_delete_takes_nothing_with_it_that_was_written`, `a_server_that_is_replaced_without_a_delete_takes_no_object_of_the_application_with_it`).
- Rights that nobody owns (65535), and by which only the server of a deleted account could do anything, stay without that server at a Bootstrap-Delete (`rights_that_nobody_owns_stay_empty_when_the_only_server_that_has_any_is_deleted`).
- Other servers go on during a bootstrap, but from when the bootstrap server asks for its first change until the end a Create, a Delete and any write to the Access Control object get 5.03, with a Max-Age of a minute at most (`servers_wait_with_rights_and_instances_while_a_bootstrap_changes_something`). An object can still be at one of these from before. The first change is then acknowledged, and done and answered once the object has answered (`what_an_object_has_begun_before_a_bootstrap_it_ends_with_the_rights_to_it`), or after 93 seconds by default. The other server gets 5.03 then, and what the object answers later changes no rights (`an_object_that_never_answers_does_not_stop_a_bootstrap`, `an_answer_that_comes_too_late_changes_no_rights`). So no other server changes the rights that the bootstrap server goes by. No MUST is broken: during a bootstrap a client may ignore requests (Core 6.1.1; 1.0.2, 5.2). No table of answers has 5.03 for these operations, but Transport 6.7 has a client take 5.00 only when no other code is more specific. A bootstrap ends after twice the EXCHANGE_LIFETIME, some 8 minutes, whatever the bootstrap server still sends (`a_bootstrap_server_that_never_ends_has_the_others_wait_for_8_minutes_at_most`).
- A write of rights is refused, and there would be none. That is an inconsistency, which the Bootstrap-Finish MUST report (Core 6.1.6), so it gets 4.06 (`a_refused_write_of_rights_does_not_open_the_device`, `a_device_does_not_stay_open_when_a_write_of_rights_is_refused`). So it does when the rights that it wrote have gone with an account (`rights_that_are_written_for_an_account_that_is_deleted_then_do_not_leave_the_device_open`).

The whole list is at the top of [`rights.rs`](crates/lwm2m-client/src/bootstrap/rights.rs). Random bootstraps are compared with a model of the text (`what_an_account_takes_with_it_is_what_the_text_says`).

## Questions of reading

Where the text can be read in more than one way, and what we do:

| Section | The question | What we do, and why |
|---|---|---|
| Core 6.4.1; 1.0.2, 5.5.1 | A server MUST start its observations again whenever a client registers. Also after a De-register? | No. The same section has the server take the observations for gone when a client deregisters, so there are none to start again, and Core 6.2 has it remove them when the lifetime is over. The application is told, and can observe again (`an_observation_ends_with_the_registration`). When a client registers again without a De-register, all start again (`an_observation_goes_on_with_the_next_registration_and_takes_nothing_of_the_last`) |
| RFC 7252, 4.7 | How long a client waits for the answer to a request that is acknowledged, or is not confirmable, is its own choice. But it MUST NOT send more than 1 byte a second (PROBING_RATE) on average to a peer that does not respond. Does one respond that acknowledges and never answers? | We say yes: the same section does not count a request that is acknowledged as outstanding. In Queue Mode a server waits for the answer too, as the next row has it. Our client and servers send no request that is not confirmable |
| Transport 6.5; 1.0.2, 8.3 | In Queue Mode a server "has to wait for a response to a request before sending out the next request from the queue". What when the response never comes? | The next goes out once the one before has ended for the application, and no sooner than 247 seconds after it was first sent, when a client may stop to expect a response to a request that nobody acknowledged (RFC 7252, 4.7). A device that sleeps by then gets it when it wakes again (`a_request_waits_for_the_answer_to_the_one_before_it`). What the server fetches of a notification that comes in blocks is not from the queue, and does not wait for a response |
| RFC 7252, 4.7 | Only one request (NSTART) may be outstanding to a server, and one that nobody acknowledged is until EXCHANGE_LIFETIME, 247 seconds after it was first sent. What ends that sooner? | Only what shows that the peer has it: its acknowledgement, a Reset of it, or its response (`what_shows_that_the_peer_had_it_ends_a_request_that_was_given_up`). Another message does not, nor does an acknowledgement whose response is rejected for a critical option: a message that is rejected acknowledges nothing (4.2) (`nothing_else_of_the_peer_ends_a_request_that_was_given_up`). The application hears that the request failed as early as without this, after 62 to 93 seconds |
| RFC 7252, 4.7 and 9.1.1 | Is a request still outstanding on a new connection? | Not in a new DTLS session, nor from another address of the device: no acknowledgement can match it there (`over_dtls_the_next_register_does_not_wait_for_the_last`, `a_new_address_after_a_start_does_not_wait_for_a_request_from_the_last`). It is on a new socket of a device whose address is the same, though its port is another, also for another client or bootstrap of the same endpoint (`another_client_of_the_same_server_waits_for_the_request_of_the_last`, `another_bootstrap_waits_for_the_request_of_the_last`): else opening a socket for each attempt would undo the rule. An endpoint that starts anew keeps the old connection open, sends that request there again when it is due, and goes on once it is acknowledged (`a_lost_request_of_the_last_client_is_sent_again_and_the_next_does_not_wait_for_long`, `another_client_goes_on_once_the_request_of_the_last_is_acknowledged`). It does not send a Register again to a server that it has no account of any more, which 4.2 allows (`an_unanswered_register_is_sent_again_only_to_a_server_that_the_device_still_has`). A request of which no transmission has left the device is not outstanding once it is given up (`a_forgotten_request_is_not_outstanding_if_it_never_left_the_device`, `a_register_that_never_left_does_not_hold_up_the_next`). A connection that ends with an error of its own takes its requests with it, also without DTLS: the client registers at once over the next, and does not count what the server may still get of the last. That the device has another address shows while it has a connection, or when the application says it (`reconnect`), or runs a client again. It holds from then on, also while no new connection can be made (`a_device_that_moved_and_cannot_connect_for_long_does_not_wait_for_its_last_request`). A new connection of another client of the endpoint does not show it, as it may be from the same address: a request over the one before counts until that one is told of the move too (`a_new_connection_after_a_start_does_not_say_that_the_device_has_moved`). A server that has to forget an address, past `max_unregistered_addresses`, forgets this with it |
| RFC 7252, 4.7 | Only NSTART requests may be outstanding "to a given server". What is one, when several accounts have its URI? | The host and the port of the URI, without DTLS. The clients of an `Endpoint` that have the same one, and its bootstrap, have one limit together (`accounts_of_the_same_server_have_one_request_outstanding_together`, `a_bootstrap_server_that_is_a_server_has_one_request_outstanding`), which is the smaller of the two that can be set (`the_smaller_limit_goes_for_the_clients_and_the_bootstrap`). The one goes first whose last request is the longest ago (`a_client_that_always_has_something_to_send_leaves_room_for_another_of_its_server`). A request that could not be sent keeps its place until it is given up, as it is tried again (`a_request_that_could_not_be_sent_keeps_its_place`). Two DTLS sessions are two, each with its own message IDs (9.1.1). Two names of one address are taken for two servers, and a `Client` that is run without an `Endpoint` does not know of others |
| Core 6.3 and RFC 7252, 4.7 | A device that restarts, registers anew, moves or deregisters may not have acknowledged a request, and may never do so. Is it sent again, and is the next one to wait for 247 seconds? | A plain read is sent again when it is due, at most 4 times, to where it was sent. The device acknowledges it once it is registered again, and the next goes out (`a_read_that_crosses_a_deregistration_does_not_hold_up_the_next`, `nothing_waits_for_long_over_a_link_that_loses_nothing`). Any other request is given up at that moment, whoever registers next: a device that has restarted would restart once more, or do it after what it was asked since (`what_changes_something_is_sent_again_to_no_registration_but_its_own`). The application hears at once that it was given up, and that the device may have done it. Its acknowledgement, response or Reset still lets the next go when it comes. If it never does, the next waits until 247 seconds after that request was first sent, unless `free_slot_early` is on |
| Core 6.2.3 and RFC 7252, 4.7 | What of a De-register while a request before it is not acknowledged? | It goes once that one does not count any more, at most 247 seconds after it was first sent, and then has its own 62 to 93 seconds to be answered (`a_deregister_waits_for_a_request_that_was_not_acknowledged`). Of two accounts of one server that is silent only one sends its De-register. That of the other waits for it, and fails unsent. A device that is switched off sooner stays registered until its lifetime is over |
| RFC 7641, 4.5.1, and RFC 7252, 4.7 | For how long is a notification outstanding that nobody acknowledged? | Until its last transmission has timed out, as RFC 7641 has it, and not for 247 seconds (`a_notification_is_outstanding_until_it_is_given_up`) |
| Core 6.2.1.1 and RFC 7252, 4.7 | The Communication Retry Timer (`/1/x/18`), 60 seconds by default, says when a client registers again after an attempt that failed. The Register before may be outstanding for longer | The timer says when the client tries, and its Register then waits until the one before does not count any more. So both rules hold: the next attempt goes out 247 seconds after the first, and not after 122 to 153. A longer timer is as it says. `Event::RegisterFailed` has the time of the timer |
| Core 6.2 and RFC 7252, 4.7 | The client has to renew its registration in time, and a Send that nobody acknowledged is in the way | With a lifetime of 680 seconds or more it sends an Update before a Send that could make it late. With a shorter one the registration can run out while the client waits, and then it registers again. So can one with any lifetime behind another account of the same server, such as a bootstrap server there that has not answered since shortly before the Update was due. In no case does it send more than it may (`an_update_waits_for_a_send_that_nobody_acknowledges_and_is_a_register_in_the_end`) |
| Core 5.1.2 | A `pmax` that does not fit `pmin` is ignored. Does the default (`/1/x/3`), or one from a level above, count in its place? | No, there is no `pmax` then. The default is for when the parameter is absent, and it is there (`a_pmax_that_is_ignored_leaves_none`). The same goes for a `pmax` of 0 |
| Core E.6; 1.0.2, E.6.1 | Errors of a firmware update MUST be reported only by the Update Result. But the example there has a Write return "a Success or Failure" | A Write that has done its part gets 2.04, whatever is wrong with the package or the URI (`what_is_wrong_with_a_whole_package_only_the_result_says`, `a_uri_that_cannot_be_fetched_never_reaches_the_firmware`). One whose package cannot be stored has failed, so it gets an error code, and the Update Result says why (`a_piece_that_cannot_be_stored_ends_the_transfer_with_its_result`). The server then does not send the rest |

## Protections, off by default

By default we follow the text, also where that lets a server empty the battery of a device, wear out its flash, or lock it out. **Without DTLS so can anyone who forges the address of that server.** Each setting below protects against one of these, and breaks a rule for that, so all are off. `Config::protected` of an `Endpoint` turns all of them on, and that of a `Client` and of a `Bootstrap` their own. The [module `endpoint`](https://docs.rs/lwm2m-client/latest/lwm2m_client/endpoint/index.html#protections) says more. A conformance test needs them off.

| Setting | The rule it breaks | By default | With the setting |
|---|---|---|---|
| `limit_updates` of a client | Core E.2: an Execute of the Registration Update Trigger (`/1/x/8`) has the client send an Update | Each one does (`each_trigger_has_its_update`), so a server can have the device send all the time | The Updates that servers cause are 8 at once and then one each 10 seconds. One can be for several triggers (`a_flood_of_triggers_leads_to_few_updates_and_the_last_to_one`) |
| `limit_disables` of a client | Core E.2: a client registers again once the Disable Timeout (`/1/x/5`) has passed | It does, however often a server disables itself (`a_server_that_disables_itself_over_and_over_is_registered_with_after_each_timeout`). With a timeout of 0 the device registers all the time | After four Disables in a short time it waits longer, so that there is one registration a minute (`a_server_that_disables_itself_over_and_over_is_left_alone_for_longer`) |
| `shortest_lifetime` of a client, 20 seconds with `protected` | Core 6.2 and E.2: a server sets the Lifetime (`/1/x/1`), and there is no shortest one | Any is taken (`a_server_can_write_any_lifetime`) and renewed in time (`a_very_short_lifetime_is_renewed_in_time`). With 1 second the device sends two Updates a second, for one message of a server | A server that writes less, other than 0, gets 4.00 (`a_server_cannot_write_a_very_short_lifetime`). What a bootstrap server or the application has set shorter is renewed no more often than each 10 seconds, and the client registers again when it is over by then (`with_a_very_short_lifetime_the_client_registers_each_10_seconds_and_no_request_hurries_it`) |
| `limit_triggers` of an endpoint | Core E.2: an Execute of the Bootstrap-Request Trigger (`/1/x/9`) has the client bootstrap | It does, at once (`a_server_can_have_the_device_bootstrap_as_often_as_it_wants`), or the bootstrap that the device has begun by itself is for that too. Each may write the flash | One that a server triggers waits for a minute after the last one that this server has triggered, and that doubles up to an hour (`what_a_server_triggers_has_a_limit_of_its_own`) |
| `keep_last_account` of a bootstrap | Core 6.1.3.3 and E.1: the account of the bootstrap server goes after the time in `/0/x/12` | It goes, also when the device has no other, and then nobody can reach the device any more (`the_account_of_the_bootstrap_server_goes_also_when_there_is_no_other`) | It stays while the device has no account of another server (`the_account_of_the_bootstrap_server_goes_also_when_it_is_the_last`), and goes once it has one (`an_account_that_stayed_as_the_last_goes_once_there_is_another`) |
| `only_configurable` of a bootstrap | Core 6.1.7.5 and 6.1.7.6; 1.0.2, 5.2.7.4 and 5.2.7.5: a bootstrap server writes and deletes any object | It does, also in the objects of the application (`an_object_of_the_application_is_written_made_and_deleted`). It can set the clock, if the application lets servers do that, and begin a download with a write to Firmware Update (`a_bootstrap_can_begin_a_download_and_store_a_package`) | Only an object that says that it is `configurable`, as those of this project are, and no resource that is `fixed`. Else it gets 4.00, and a Delete of everything leaves the object (`only_what_is_configurable_changes_when_the_application_wants_that`, `what_only_the_device_knows_is_not_written`, `a_bootstrap_makes_and_deletes_the_firmware_object_and_begins_no_update`) |
| `keep_last_rights` of a client | Core 8.1.2.2: when the server that owns an instance deletes it, the rights to it go | Also the last there are (`the_last_rights_go_too_with_what_they_are_about`). Then each server may do everything, so the owner of the last can bring that about for all. No other server can | The last instance of the Access Control object stays (`the_last_rights_stay_when_what_they_are_about_is_deleted`) |
| `keep_rights` of a bootstrap | Transport 5.2.5, points 2 and 3, and Core 6.1.7.6: at a Bootstrap-Delete of the account of a server, the rights that it has go, and with them what it owns and nobody else can get to. A bootstrap server can delete any instance of the Access Control object | They go then, also when the account is written again (`the_rights_go_with_the_account_also_when_it_is_written_again`), with an instance of Firmware Update that it owns and nobody else has rights to (`what_only_a_deleted_server_could_get_to_goes_but_for_the_device_object`). An instance of the Access Control object that only it had access to, and that no other server owns, goes too, and other servers lose the rights in it (`the_rights_of_others_go_with_the_only_server_that_could_get_to_them_unless_they_are_kept`). When none are left after that, or after the bootstrap server has deleted each, each server may do everything (`the_last_rights_can_be_deleted_one_by_one_and_go_with_an_account`) | They go at the end, and only when the account is not there again then (`a_server_whose_account_is_written_again_keeps_its_rights`). Rights that were written for an account which was made and deleted in the same bootstrap stay. An object that can have no other instance keeps its one, without rights (`what_the_device_brings_stays_without_rights_when_its_server_goes`). The rights of other servers stay (`the_rights_of_others_go_with_the_only_server_that_could_get_to_them_unless_they_are_kept`). A bootstrap that would leave no rights is refused with 4.06 (`a_bootstrap_is_refused_that_would_take_all_rights_away_by_the_way`), unless the bootstrap server has deleted the whole object, with `/2` or `/`, and got no error that may be about rights after that (`only_an_error_that_may_be_about_rights_keeps_a_device_from_being_opened`) |

One more setting breaks a rule. It protects nothing, so `Config::protected` leaves it off:

| Setting | The rule it breaks | By default | With the setting |
|---|---|---|---|
| `free_slot_early` in `transfers.exchange` of a client, a bootstrap and a server | RFC 7252, 4.7: a request that nobody acknowledged is outstanding until 247 seconds after it was first sent, and only one may be. Transport 6.5, for a server in Queue Mode | The next request waits for that long (`a_request_nobody_acknowledged_is_outstanding_for_the_whole_lifetime`) | It goes once the one before is given up, so a device or a server is back 1 to 3 minutes sooner after an outage, and a client gives up a Send for an Update that is due (`a_request_that_was_given_up_makes_room_at_once_when_that_is_asked_for`, `a_send_that_is_not_acknowledged_is_given_up_for_an_update_that_is_due`) |

The limits to sizes and counts are no such settings: they are always on, and [most can be set](#where-we-differ-on-purpose).

## What is not planned

SMS, smartcards, LoRaWAN and the non-IP transport of 3GPP. All are optional, and conformance does not need them. CoAP over TCP, OSCORE and certificate enrollment (EST) are optional and not there either.
