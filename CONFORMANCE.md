# Conformance

What this project has of LwM2M 1.0.2 and 1.1.1, item by item, and which tests show it.

**This is our own claim.** Nobody else has checked it, and it is no certificate: only [OMA SpecWorks](https://omaspecworks.org) gives those. It is about what is on `main`, which may be more than the last release has.

The specifications list what an implementation has to have in their appendix B, the Static Conformance Requirements. The tables below have every item of these lists, in:

- LwM2M 1.0.2, OMA-TS-LightweightM2M-V1_0_2-20180209-A
- LwM2M 1.1.1, in two parts: Core and Transport

**We do not conform in full.** Some mandatory items are there only in part.

| | Mandatory: yes | partly | no | Optional: yes | partly | no |
|---|---|---|---|---|---|---|
| Client, LwM2M 1.0.2 | 30 | 0 | 0 | 28 | 2 | 8 |
| Client, Core 1.1.1 | 37 | 0 | 0 | 34 | 1 | 8 |
| Client, Transport 1.1.1 | 5 | 0 | 0 | 11 | 1 | 4 |
| Server, LwM2M 1.0.2 | 40 | 0 | 0 | 5 | 0 | 1 |
| Server, Core 1.1.1 | 46 | 0 | 0 | 11 | 0 | 2 |
| Server, Transport 1.1.1 | 5 | 0 | 0 | 0 | 0 | 0 |
| Bootstrap server, Core 1.1.1 | 1 | 0 | 0 | 0 | 0 | 0 |
| All | 164 | 0 | 0 | 89 | 4 | 23 |

An item that is in the lists of Core and of Transport counts in both. The headings below say where that is so, and an item without a word about it is in Core's. `scripts/check.sh` counts the rows, and fails with the right table when this one differs.

## How to read the tables

- An ID is without the `LwM2M-` in front. Its last letter says whether the item is mandatory (`M`) or optional (`O`), and the one before whether it is for a client (`C`), a server (`S`) or a bootstrap server (`BS`).
- **Yes**: the code has it. **Partly**: it lacks something that the last column names. **No**: it is not there. What is being worked on, and is not on `main`, is a no.
- An optional resource that is not there is no gap: it "MAY be omitted from some or even all Instances" (Core 7.1; 1.0.2, 6.1). The row of its object names it.
- An item is not a yes when we do not meet a rule about it, in the section that the specification names for it. The rule may be about something else in that section, such as another parameter: then the row of that has it. When we differ from the text on purpose and it is still a yes, its row says so.
- The last column has the names of tests, and not all that there are. "No test" is what we have and no test shows. `grep -rn "fn <name>" crates tests` finds one, and `scripts/check.sh` fails when one of them is not there. Those in `tests/interop` run against Eclipse Leshan, the others against our own client or server, or messages in the test.
- "Tokio" is `lwm2m-tokio`, and "Embassy" is `lwm2m-embassy`, which has the client only. On Embassy two things are off by default: DTLS, which needs the feature `dtls`, and IPv6, which needs `proto-ipv6`.

## Client

### Attributes and interfaces

| What | 1.0.2 | 1.1.1 | Have | Shown by |
|---|---|---|---|---|
| Attributes, what they can be attached to, and their characteristics | – | ATTR-001-C-M, ATTR-002-C-M, ATTR-003-C-M | Yes | `attributes_are_kept_where_they_are_written_and_discovered`, `the_nearest_level_sets_an_attribute_and_the_server_object_the_rest`, `each_server_has_attributes_of_its_own` |
| `<PROPERTIES>` attributes: `dim` and `ver` | – | ATTR-004-C-M | Yes | `a_discover_lists_what_there_is`, `a_register_has_the_lifetime_and_the_versions_of_the_objects` |
| `<NOTIFICATION>` attributes | – | ATTR-005-C-M | Yes | `thresholds_and_steps_decide_what_is_a_change`, `pmax_notifies_without_a_change`, `the_evaluation_periods_say_when_to_look`. `gt` and `lt` can be negative too, which the grammar does not have. |
| The operations of each interface, and who starts them | – | INTR-001-C-M | Yes | `our_client_registers_with_leshan_over_ipv4`, `our_client_takes_and_gives_an_instance_in_each_format`, `leshan_observes_our_client_in_each_format`, `leshan_observes_several_paths_in_one_request`, `our_client_is_configured_by_leshan_and_registers_with_leshan` |

### Bootstrap

| What | 1.0.2 | 1.1.1 | Have | Shown by |
|---|---|---|---|---|
| At least one bootstrap mode | BOOT-001-C-M | BOOT-001-C-M | Yes | `a_device_from_the_factory_gets_a_server_to_register_with`, `our_client_is_configured_by_leshan_and_registers_with_leshan` |
| An account of a bootstrap server from the factory | – | BOOT-001a-C-O | Yes | `a_device_from_the_factory_gets_a_server_to_register_with` |
| Factory bootstrap | BOOT-002-C-O | BOOT-002-C-O | Yes | `servers_register_in_their_order_and_those_without_one_at_once`. The application gives the objects their accounts. |
| Bootstrap from a smartcard | BOOT-003-C-O, BOOT-011-C-O, BOOT-012-C-O, BOOT-013-C-O | BOOT-003-C-O, BOOT-011-C-O, BOOT-012-C-O, BOOT-013-C-O | No | No smartcard. |
| Client initiated bootstrap | BOOT-004-C-O | BOOT-004-C-O | Yes | `our_client_is_configured_by_leshan_and_registers_with_leshan`, `a_device_with_only_its_bootstrap_server_is_configured_and_registers`, `the_account_of_the_bootstrap_server_goes_when_its_time_is_over`. After a restart the application [says how much is left](#where-we-differ-on-purpose) of the time of the bootstrap server's account. |
| Server initiated bootstrap in 1.0.2, which the bootstrap server starts | BOOT-005-C-O | – | Partly | `the_bootstrap_server_can_start_once_the_device_lets_it`, `the_bootstrap_server_moves_a_device_that_lets_it_to_another_server`, `a_bootstrap_server_connects_to_a_device_that_has_no_session`, `a_device_that_waits_for_its_bootstrap_server_makes_a_session_for_each_bootstrap`. Off until the application turns it on. On Tokio the bootstrap server can also be the one that starts DTLS (7.1.6), which is turned on by itself. What is missing is on Embassy: there the bootstrap server cannot start DTLS with a device that has no session, and can only use one that the device has made to wait for it. Not tested against another implementation. After a restart the application [says how much is left](#where-we-differ-on-purpose) of the time of the bootstrap server's account. |
| Server initiated bootstrap in 1.1.1, which is an Execute of `/1/x/9` | – | BOOT-005-C-O | Yes | `a_server_can_have_the_device_bootstrap`, `a_server_moves_the_device_to_another_with_the_bootstrap_trigger`. Only when the application sets `can_bootstrap`. |
| Bootstrap information of a server | BOOT-006-C-M | BOOT-006-C-M | Yes | `a_device_from_the_factory_gets_a_server_to_register_with`, `credentials_are_what_their_resources_say` |
| Bootstrap information of a bootstrap server | BOOT-007-C-O | BOOT-007-C-O | Yes | `the_bootstrap_server_can_renew_its_own_account`, `a_new_bootstrap_account_takes_the_place_of_the_one_there_is` |
| Taking the bootstrap information that is sent | BOOT-008-C-M | BOOT-008-C-M | Yes | `our_client_is_configured_by_leshan_in_each_format`, `a_resource_is_written_where_it_is_and_where_it_is_not`, `a_bootstrap_server_writes_what_the_others_can_only_read`. On purpose not the values of Firmware Update. An object that the application writes takes them when it says that it is `configurable`. |
| The bootstrap sequence, in 1.0.2 | BOOT-009-C-M | – | Yes | `a_device_without_servers_bootstraps_and_registers_in_the_order_it_is_given`, `the_bootstrap_server_cannot_start_before_the_device_has_tried_its_accounts`, `a_bootstrap_waits_for_the_hold_off_time`, `a_device_of_1_0_bootstraps_only_when_all_servers_fail`. A device that registers as 1.0 goes by all its servers, unless it has the resource of 1.1 (`/1/x/16`) all the same. |
| The bootstrap sequence, in 1.1.1 | – | BOOT-009-C-M | Yes | `a_device_without_servers_bootstraps_and_registers_in_the_order_it_is_given`, `the_bootstrap_server_cannot_start_before_the_device_has_tried_its_accounts`, `a_bootstrap_waits_for_the_hold_off_time`, `a_failure_makes_the_device_bootstrap_unless_the_server_says_not_to`. 6.1.4 has the same words as 1.0.2, with all servers. But 6.2.1.1 has a resource for each server (`/1/x/16`), which says whether to bootstrap when that one fails, and is true by default. We go by that. |
| Bootstrap security | BOOT-010-C-M | BOOT-010-C-M | Yes | `our_client_is_configured_by_leshan_over_dtls_and_registers_with_the_key_it_got`, `a_server_with_a_key_is_not_reached_without_it`, `a_server_whose_key_a_bootstrap_changes_gets_a_new_connection`, `a_device_gets_its_keys_whichever_datagram_is_lost_repeated_or_late`, `our_client_with_a_pre_shared_key_gets_raw_public_keys_from_leshan`, `a_device_can_change_from_a_pre_shared_key_to_a_raw_public_key`, `a_device_can_change_from_a_raw_public_key_to_a_pre_shared_key`, `our_client_with_a_pre_shared_key_gets_a_certificate_from_leshan`, `our_client_with_a_certificate_is_configured_by_leshan`, `a_device_can_change_from_a_pre_shared_key_to_a_certificate`, `our_client_gets_an_authority_and_the_name_of_its_server_from_leshan`, `over_dtls_each_bootstrap_has_a_connection_of_its_own`, `over_dtls_a_bootstrap_that_fails_leaves_its_connection_to_no_other`, `an_endpoint_gets_a_new_session_when_a_bootstrap_changes_the_key_of_a_server`, `a_client_by_itself_is_told_when_a_bootstrap_has_changed_its_account`, `a_client_by_itself_gets_a_new_session_when_a_bootstrap_changes_its_key`, `a_client_that_has_given_up_registers_again_once_a_bootstrap_has_renewed_its_account`, `over_dtls_a_start_that_is_refused_leaves_its_connection_to_no_other`, `a_client_that_has_given_up_goes_on_when_its_first_connection_with_a_new_key_fails`, `a_client_that_has_given_up_registers_with_the_key_that_a_bootstrap_gives_it`. DTLS with a pre-shared key, and on Tokio also with raw public keys and with certificates. When a bootstrap writes the instance of the Security object of a server, the endpoint closes the connection to it, and registers over a new one, which is a new DTLS session with the new key. Each attempt to bootstrap goes over a new connection, and over DTLS the endpoint also makes a new one for the next bootstrap that the server starts. An application that uses a `Client` without the endpoint makes the connections itself, and `Client::bootstrapped` tells it when a bootstrap has changed the account, so that it has to make a new one. |
| Bootstrap-Request | BOOT-014-C-O | BOOT-014-C-O | Yes | `the_parameters_are_written_as_each_version_has_them`, `a_request_that_fails_is_tried_again_as_often_as_the_configuration_says` |
| Bootstrap-Finish, -Discover, -Write and -Delete, and in 1.1 -Read | BOOT-015-C-O | BOOT-015-C-O | Yes | `deleting_everything_leaves_the_bootstrap_account_and_what_is_fixed`, `a_delete_of_everything_takes_the_instances_of_all_our_objects_but_the_device`, `leshan_deletes_everything_our_client_has_but_the_device`, `only_the_server_and_the_access_control_objects_can_be_read`, `several_instances_are_written_at_once_and_each_is_replaced`, `the_client_of_this_workspace_says_what_it_has`. **The yes is for the objects of this project.** An object that the application writes is neither written nor deleted, on purpose, until it says that it is `configurable`. A device with one that does not say so does not meet 6.1.7.5 and 6.1.7.6 of Core in full. No other implementation has written our Device, Connectivity Monitoring, Location or Connectivity Statistics object in a bootstrap, as Leshan's bootstrap server cannot. |
| Finding and reporting a configuration that is not consistent | BOOT-016-C-O | BOOT-016-C-O | Yes | `a_configuration_that_is_not_consistent_can_be_corrected` |
| Bootstrap again when one does not finish in time | – | BOOT-017-C-O | Yes | `a_session_that_ends_half_way_changes_nothing_and_is_tried_again` |
| No answers to other servers during a bootstrap | – | BOOT-018-C-O | Partly | `other_servers_are_ignored_while_the_bootstrap_server_configures_the_device`. Only in a bootstrap that the bootstrap server started. In one that the device asked for, the others get answers. |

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
| `pmax` | DMSE-006-C-O | DMSE-006-C-O | Yes | `pmax_notifies_without_a_change` |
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
| The data types of appendix C | – | IDT-006-C-M | Yes | `our_client_takes_and_gives_a_value_of_each_type_in_each_format`, `a_number_must_be_of_the_type_and_fit` |
| A unique client identifier | – | IDT-007-C-M | Yes | `a_register_is_written_as_each_version_has_it`, `a_client_registers_only_under_the_name_of_its_identity`. The application chooses it, and has to choose one of its own for each device. |
| SenML JSON and SenML CBOR | – | IDT-008-C-O | Yes | `the_specifications_device_is_the_same_in_every_format`, `our_client_takes_and_gives_an_instance_in_each_format` |

### Security (1.1.1: in Transport only)

| What | 1.0.2 | 1.1.1 | Have | Shown by |
|---|---|---|---|---|
| At least one key mode | SEC-001-C-M | SEC-001-C-M | Yes | `our_client_talks_with_leshan_over_dtls_and_ipv4`, `it_registers_with_its_key_and_the_server_gets_to_the_objects`. Pre-shared keys, and on Tokio raw public keys and certificates. |
| Pre-shared keys | SEC-002-C-O | SEC-002-C-O | Yes | `a_client_and_a_server_talk_with_each_cipher_suite`, `our_client_talks_with_leshan_over_dtls_and_ipv4`, `an_endpoint_bootstraps_and_each_server_gets_its_own_key`. On Embassy there is only the cipher suite `TLS_PSK_WITH_AES_128_CCM_8`, which is the one that a client has to have. The server is asked for the name in SNI (`/0/x/14`), if there is one: `a_device_asks_for_the_name_of_its_account_with_each_kind_of_credentials`, `the_server_is_asked_for_the_name_that_goes_with_the_key` on Embassy, and `leshan_takes_our_client_when_it_asks_for_the_name_that_leshan_gave_it`. |
| Raw public keys | SEC-003-C-O | SEC-003-C-O | Yes | `our_client_talks_with_leshan_with_raw_public_keys`, `a_client_and_a_server_talk_with_raw_public_keys`, `a_client_refuses_a_server_with_another_raw_public_key`, `an_account_with_a_key_of_no_use_names_its_resource`, `a_device_asks_for_the_name_of_its_account_with_each_kind_of_credentials`. On Tokio, also with the name in SNI. On Embassy there are none, and an account with them is refused. |
| X.509 certificates | SEC-004-C-O | SEC-004-C-O | Yes | `our_client_talks_with_leshan_with_certificates`, `our_client_and_leshan_trust_the_same_authority`, `each_certificate_usage_is_what_the_specification_says`, `a_client_refuses_a_server_whose_certificate_does_not_lead_to_the_authority`, `only_a_certificate_that_is_not_known_in_full_needs_the_name`, `a_certificate_that_is_known_by_its_key_alone_needs_the_name`, `a_server_at_an_ip_address_that_is_known_by_its_key_has_that_or_its_sni_name`, `a_certificate_that_is_known_has_to_be_valid_too`, `without_the_time_no_certificate_is_accepted`, `a_server_is_asked_for_by_a_dns_name_only`, `without_a_name_in_its_account_a_device_asks_for_the_host_only_with_a_certificate`, `a_confined_authority_names_a_server_only_in_a_form_that_was_compared`. On Tokio, with the four usages of 1.1.1, the name of the server, the dates and Server Name Indication. The name of a certificate that is known in full, or by the hash of all of it, is not compared, which 1.0.2 has otherwise. It is when only the public key is known, or its hash. For both see [where we differ](#where-we-differ-on-purpose). An authority has to have signed with ECDSA: with SHA-256 and a key of P-256, or with SHA-384 and one of P-384. No other signature of one is taken, such as one with RSA. Nothing finds out whether a certificate has been revoked, which is optional. On Embassy there are none, and an account with them is refused. |
| NoSec | SEC-005-C-O | SEC-005-C-O | Yes | `a_client_registers_and_deregisters_over_ipv4`, `it_registers_and_its_objects_answer_the_server` |
| UDP channel security | SEC-006-C-O | SEC-006-C-O | Partly | `our_client_talks_with_leshan_over_dtls_and_ipv4`, `it_registers_whichever_datagram_is_lost_repeated_or_late`. DTLS 1.2 with pre-shared keys, and on Tokio with raw public keys and with certificates. |
| Smartcard secure channel | SEC-007-C-O, SEC-009-C-O | SEC-007-C-O, SEC-009-C-O | No | No smartcard. |
| Access control | SEC-008-C-O | SEC-008-C-O | Yes | `each_operation_on_an_instance_takes_its_right_and_no_other`, `no_request_gets_to_an_object_without_a_right`, `no_server_gets_a_right_that_nobody_gave_it`, `a_server_is_not_notified_of_what_it_may_not_read_any_more`. With the feature `access-control`. It [differs](#where-we-differ-on-purpose) in when rights go. |

### Mechanisms (1.1.1: in Core and in Transport)

| What | 1.0.2 | 1.1.1 | Have | Shown by |
|---|---|---|---|---|
| Queue Mode | MEC-001-C-O | MEC-001-C-O | Yes | `it_may_sleep_some_time_after_the_last_message_until_the_next_update`, `leshan_waits_for_our_client_in_queue_mode` |
| UDP binding | MEC-002-C-M | MEC-002-C-M | Yes | `our_client_registers_with_leshan_over_ipv4`, `our_client_registers_with_leshan_over_ipv6` |
| SMS binding | MEC-003-C-O | MEC-003-C-O | No | No SMS. |

### Objects (1.1.1: in Core and in Transport)

| What | 1.0.2 | 1.1.1 | Have | Shown by |
|---|---|---|---|---|
| Security | OBJ-001-C-M | OBJ-001-C-M | Yes | `credentials_are_what_their_resources_say`, `a_device_from_the_factory_gets_a_server_to_register_with`, `the_account_of_the_bootstrap_server_goes_when_its_time_is_over`, `the_time_goes_on_over_a_restart_when_the_application_says_how_much_is_left`, `an_account_says_how_its_server_is_checked`. Those of 1.1.1 for certificates, the name of the server and cipher suites (13 to 16) are there with the feature `certificates` of `lwm2m-client`, which `lwm2m-tokio` and `lwm2m-embassy` turn on for DTLS. Those for SMS (6 to 9), which are optional, are not there, as we do not have SMS. The link to an OSCORE object (17) can only say that there is none. |
| Server, in 1.0.2 | OBJ-002-C-M | – | Yes | `the_server_object_is_replaced_whole_or_not_at_all`, `the_server_changes_the_lifetime`, `a_server_that_disables_itself_is_left_alone_for_that_long`, `the_server_triggers_an_update`, `a_flood_of_triggers_leads_to_few_updates_and_the_last_to_one`, `the_server_object_has_the_last_alert_and_other_servers_are_told`, `a_binding_that_the_device_cannot_work_with_is_refused`. The Updates that servers cause are 8 at once and then one each 10 seconds, so one can be for several triggers. A Lifetime below 20 seconds is refused (`a_server_cannot_write_a_very_short_lifetime`). The registrations after a Disable are limited too: `a_server_that_disables_itself_over_and_over_is_left_alone_for_longer`. |
| Server, in 1.1.1 | – | OBJ-002-C-M | Yes | The same tests. The TLS-DTLS Alert Code (11) has the most recent alert, also one that ends nothing (E.2): `the_server_object_has_a_warning_of_a_session_that_goes_on`, on Tokio and on Embassy. An `Endpoint` has that for each server (`an_endpoint_notes_a_warning_of_a_session_that_goes_on`). An alert that is not encrypted may be from anyone, and what comes of it is [our choice](#where-we-differ-on-purpose). Of the warnings of a session a server that observes the resource is told no more often than its Minimum Period says, and of the last (`a_server_that_observes_the_alerts_is_told_as_often_as_it_asked_and_of_the_last`). These are optional, and not there: APN Link (10), as the device picks its network itself, Last Bootstrapped (12), Trigger (21), as there is no SMS, and Preferred Transport (22), as there is only UDP. |
| Access Control | OBJ-003-C-O | OBJ-003-C-O | Yes | `an_owner_manages_the_rights_to_what_it_owns`, `a_bootstrap_server_writes_and_reads_access_rights`, `rights_that_cannot_be_are_refused`. With the feature `access-control`. It [differs](#where-we-differ-on-purpose) in when its last instance goes. |
| Device | OBJ-004-C-M | OBJ-004-C-M | Yes | `the_device_object_has_what_it_is_given`, `a_server_sets_the_clock_when_the_application_takes_the_time`. The application sets its clock when a server writes the Current Time (`/3/0/13`), or does not let it, which is 4.05. ExtDevInfo (`/3/0/22`), which is optional, is not there: a device with other hardware to tell of has a Device object of its own. |
| Connectivity Monitoring | OBJ-005-C-O | OBJ-005-C-O | Yes | `a_server_sees_of_the_network_what_the_device_knows`, `leshan_reads_and_observes_the_network_of_our_client`. The application gives the values. |
| Firmware Update | OBJ-006-C-O | OBJ-006-C-O | Yes | `a_package_is_stored_piece_by_piece_and_installed`, `leshan_pushes_a_package_of_several_hundred_kib_and_has_it_installed`, `leshan_gives_a_uri_and_our_client_says_how_it_went`. With the feature `firmware-update`. The application stores, checks and installs the package, and fetches it when it gets a URI. |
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
| The operations of each interface, and who starts them | – | INTR-001-S-M | Yes | `leshans_client_registers_with_us_over_ipv4`, `leshan_takes_and_gives_an_instance_in_each_format`, `we_observe_leshans_client`, `we_observe_several_values_of_leshans_client_at_once`, `leshans_client_is_configured_by_us_and_registers_with_us` |

### Bootstrap

| What | 1.0.2 | 1.1.1 | Have | Shown by |
|---|---|---|---|---|
| Server initiated bootstrap in 1.0.2, which the bootstrap server starts | BOOT-005-S-M | – | Yes | `the_server_starts_with_a_client_that_did_not_ask`, `the_bootstrap_server_moves_a_device_that_lets_it_to_another_server`, `a_device_that_waits_for_its_bootstrap_server_makes_a_session_for_each_bootstrap`, `a_bootstrap_server_connects_to_a_device_that_has_no_session`. It starts DTLS itself with a device that has no session (7.1.6), where the application tells it to with `DtlsHandle`. What it does with the names in that section is [below](#where-we-differ-on-purpose). Tested with our own client only. |
| Server initiated bootstrap in 1.1.1, which is an Execute of `/1/x/9` | – | BOOT-005-S-M | Yes | `leshans_client_bootstraps_again_when_we_say_so`, `a_server_moves_the_device_to_another_with_the_bootstrap_trigger` |
| Bootstrap security, in 1.0.2 | BOOT-010-S-M | – | Yes | The same tests as for 1.1.1, below, `a_server_cannot_start_with_a_device_that_has_no_session`, `a_bootstrap_server_connects_to_a_device_that_has_no_session`, `a_device_that_waits_for_its_bootstrap_server_makes_a_session_for_each_bootstrap`, `a_server_does_not_start_in_the_session_that_a_device_is_configured_in`, `a_server_does_not_start_in_a_session_in_which_the_device_has_sent_anything`, `a_device_that_refuses_a_start_makes_another_session_for_the_next` and `a_device_that_never_heard_of_a_start_makes_another_session_for_the_next`. A bootstrap needs a new secure session, which the device or the bootstrap server makes. `BootstrapHandle::start` only takes one in which nothing was sent yet, however old it is, and refuses any other. Such a session is one that `DtlsHandle::connect` has made, or that the device has made to wait for this. When a start fails the server ends the session, and tells the device again until it has another. A device that asks for a bootstrap has to make the session for that itself, and our server does not check that it is new. |
| Bootstrap security, in 1.1.1 | – | BOOT-010-S-M | Yes | `leshans_client_is_configured_by_us_over_dtls_and_registers_with_the_key_it_got`, `leshans_client_with_a_raw_public_key_is_configured_by_us`, `leshans_client_with_a_certificate_is_configured_by_us`, `a_device_gets_only_the_configuration_of_its_identity`, `leshans_client_gets_an_authority_from_us`, `a_device_is_given_the_authority_and_the_name_of_its_server`. Pre-shared keys, raw public keys and certificates. The cipher suites with CBC are off until the application turns them on, as below. |

### Registration

| What | 1.0.2 | 1.1.1 | Have | Shown by |
|---|---|---|---|---|
| Register | CR-001-S-M | CR-001-S-M | Yes | `a_client_stays_registered_until_it_deregisters`, `leshans_client_registers_with_us_over_ipv4`, `a_wrong_register_is_refused` |
| Endpoint Client Name | CR-002-S-M | CR-002-S-M | Yes | `what_leshan_registers_with_is_read`, `who_may_register_is_decided_by_the_access`, `a_client_registers_only_under_the_name_of_its_identity` |
| Lifetime | CR-003-S-M | CR-003-S-M | Yes | `a_registration_ends_when_its_lifetime_and_the_grace_pass` |
| LwM2M Version | CR-004-S-M | CR-004-S-M | Yes | `a_wrong_register_is_refused`, `a_version_1_0_client_registers_and_turns_queue_mode_off` |
| Binding Mode | CR-005-S-M | CR-005-S-M | Yes | `each_version_has_its_bindings`, `an_update_can_turn_queue_mode_on_and_off` |
| SMS Number | CR-006-S-M | CR-006-S-M | Yes | `a_register_is_written_as_each_version_has_it`, `an_update_changes_what_it_has_and_no_more`. The application gets it. There is no SMS binding. |
| Objects and Object Instances | CR-007-S-M | CR-007-S-M | Yes | `what_leshan_sends_is_read_and_written_the_same`, `a_register_in_blocks_registers_with_all_objects` |
| Update | CR-008-S-M | CR-008-S-M | Yes | `an_update_changes_what_it_has_and_no_more`, `only_the_identity_that_registered_updates_and_deregisters` |
| De-register | CR-009-S-M | CR-009-S-M | Yes | `a_client_stays_registered_until_it_deregisters` |
| A client that sends no Update is removed, with its observations | – | CR-010-S-M | Yes | `a_registration_ends_when_its_lifetime_and_the_grace_pass`, `an_observation_ends_with_the_registration`, `leshans_client_expires_when_it_is_killed` |
| Registration control resources (`/1/x/13` to `/1/x/20`) | – | CR-011-S-O | Yes | `a_device_from_the_factory_is_bootstrapped_and_registers_with_its_servers_in_order`. The bootstrap server writes them as any other values. |

### Device management

| What | 1.0.2 | 1.1.1 | Have | Shown by |
|---|---|---|---|---|
| Read | DMSE-001-S-M | DMSE-001-S-M | Yes | `each_operation_is_sent_and_answered_as_the_specification_has_it`, `leshan_takes_and_gives_a_value_of_each_type_in_each_format` |
| Discover | DMSE-002-S-M | DMSE-002-S-M | Yes | `leshan_keeps_attributes_and_discovers_them`, `leshan_discovers_the_instances_of_a_resource` |
| Write | DMSE-003-S-M | DMSE-003-S-M | Yes | `leshan_takes_and_gives_an_instance_in_each_format`, `what_is_written_is_in_the_payload` |
| Write-Attributes | DMSE-004-S-M | DMSE-004-S-M | Yes | `each_operation_is_sent_and_answered_as_the_specification_has_it`, `leshan_keeps_attributes_and_discovers_them` |
| `pmin`, `pmax`, `gt`, `lt` and `st` | DMSE-005-S-M, DMSE-006-S-M, DMSE-007-S-M, DMSE-008-S-M, DMSE-009-S-M | DMSE-005-S-M, DMSE-006-S-M, DMSE-007-S-M, DMSE-008-S-M, DMSE-009-S-M | Yes | `leshan_keeps_attributes_and_discovers_them`, `a_query_reads_back_as_it_is_written` |
| Execute | DMSE-010-S-M | DMSE-010-S-M | Yes | `leshan_executes_with_arguments` |
| Create and Delete | DMSE-011-S-M, DMSE-012-S-M | DMSE-011-S-M, DMSE-012-S-M | Yes | `leshan_creates_and_deletes_instances` |
| Read-Composite and Write-Composite | – | DMSE-013-S-O, DMSE-014-S-O | Yes | `values_of_several_objects_are_read_at_once`, `values_of_several_objects_are_written_at_once`, `leshan_reads_and_writes_values_of_several_objects_at_once` |
| Send | – | DMSE-015-S-O | Yes | `a_client_sends_values_of_what_it_registered`, `leshans_client_sends_us_values` |

### Information reporting

| What | 1.0.2 | 1.1.1 | Have | Shown by |
|---|---|---|---|---|
| Observe | IR-001-S-M | IR-001-S-M | Yes | `a_device_is_observed_until_the_application_stops`, `we_observe_leshans_client`, and when a client registers again `an_observation_goes_on_with_the_next_registration_and_takes_nothing_of_the_last`, `an_observation_goes_on_when_leshans_client_starts_again`. When a registration has expired, its observations have ended, as Core 6.2 has it, and the application has to observe the device again when it is back. |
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
| Pre-shared keys | SEC-002-S-M | SEC-002-S-M | Yes | `leshans_clients_that_have_only_cbc_register_with_us_when_we_allow_it`, `leshans_client_registers_with_us_over_dtls_and_ipv4`, `a_client_and_a_server_talk_with_each_cipher_suite`. **TLS_PSK_WITH_AES_128_CBC_SHA256 is off until the application turns it on**, with the feature `cbc` and `with_weak_cbc_cipher_suites`: see [where we differ](#where-we-differ-on-purpose). |
| Raw public keys | SEC-003-S-M | SEC-003-S-M | Yes | `leshans_clients_that_have_only_cbc_register_with_us_when_we_allow_it`, `leshans_clients_register_with_us_with_every_kind_of_credentials_on_one_port`, `a_client_whose_raw_public_key_is_not_known_is_told_so_at_once`, `a_client_with_a_raw_public_key_registers_only_under_its_name`, `a_registration_ends_with_the_name_that_its_raw_public_key_had`. **TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256 is off until the application turns it on**, with the feature `cbc` and `with_weak_cbc_cipher_suites`: see [where we differ](#where-we-differ-on-purpose). |
| X.509 certificates | SEC-004-S-M | SEC-004-S-M | Yes | `leshans_clients_that_have_only_cbc_register_with_us_when_we_allow_it`, `leshans_clients_register_with_us_with_every_kind_of_credentials_on_one_port`, `a_client_whose_certificate_is_not_known_is_told_so_at_once`, `a_client_with_a_certificate_registers_only_under_the_name_the_application_gives`, `a_registration_ends_with_the_name_that_its_certificate_had`, `leshans_client_checks_our_certificate_with_every_usage_and_we_follow_its_own`, `a_client_registers_only_under_the_name_in_the_certificate_that_an_authority_signed`, `a_server_refuses_a_client_whose_certificate_does_not_lead_to_the_authority`, `a_confined_authority_names_a_client_only_in_a_form_that_was_compared`. Certificates that the server knows, and those that an authority has signed. Of the signatures of authorities it takes the same as [a client](#client). The server has one certificate, whatever name a client asks for. **TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256 is off until the application turns it on**, with the feature `cbc` and `with_weak_cbc_cipher_suites`: see [where we differ](#where-we-differ-on-purpose). |
| NoSec | SEC-005-S-M | SEC-005-S-M | Yes | `leshans_client_registers_with_us_over_ipv4`, `a_name_from_an_address_it_may_not_come_from_is_refused`, `a_device_is_bootstrapped_only_from_an_address_of_its_name`. The library cannot know what the network has authenticated, so a server and a bootstrap server over UDP are not made until the application chooses: a `NamesByAddress`, which says what names may come from what addresses and has the endpoint name compared with that, or `AnyNameFromAnywhere`, which compares nothing. The second is for tests and for a network that authenticates nobody, as 1.0.2 (7.1.10) allows for. 1.1.1 does not. |
| UDP channel security | SEC-006-S-M | SEC-006-S-M | Yes | `leshans_client_registers_with_us_over_dtls_and_ipv4`, `leshans_clients_register_with_us_with_every_kind_of_credentials_on_one_port`. DTLS 1.2 with pre-shared keys, raw public keys and certificates. The cipher suites with CBC are off until the application turns them on, as above. Of the curves secp256r1, X25519 and secp384r1 the server takes the first that the client has for the key exchange, and secp256r1 when the client does not say (`a_client_that_does_not_say_its_curves_gets_the_one_that_all_have`). **It ends a session in which the client has sent nothing for 25 hours, also when the registration is longer** (`a_session_with_nothing_from_the_client_ends`). For longer lifetimes the application sets `idle_timeout`. |

### Mechanisms (1.1.1: in Core only)

| What | 1.0.2 | 1.1.1 | Have | Shown by |
|---|---|---|---|---|
| Queue Mode | MEC-001-S-M | MEC-001-S-M | Yes | `requests_wait_for_a_device_that_sleeps_and_go_in_order`, `what_waits_goes_only_to_the_client_it_is_for`, `requests_wait_for_leshans_client_in_queue_mode` |
| UDP binding | MEC-002-S-M | MEC-002-S-M | Yes | `leshans_client_registers_with_us_over_ipv4`, `leshans_client_registers_with_us_over_ipv6` |
| SMS binding | MEC-003-S-O | MEC-003-S-O | No | No SMS. |

### Objects (1.1.1: in Core only)

| What | 1.0.2 | 1.1.1 | Have | Shown by |
|---|---|---|---|---|
| Security | OBJ-001-S-M | OBJ-001-S-M | Yes | `the_account_of_a_server_is_written_whole_in_the_format_the_client_prefers`. The bootstrap server writes it. |
| Server | OBJ-002-S-M | OBJ-002-S-M | Yes | `the_account_of_a_server_is_written_whole_in_the_format_the_client_prefers`, `each_operation_is_sent_and_answered_as_the_specification_has_it` |
| Device | OBJ-004-S-M | OBJ-004-S-M | Yes | `each_operation_is_sent_and_answered_as_the_specification_has_it`, `the_types_of_values_come_from_the_model` |
| Access Control, Connectivity Monitoring, Location, Connectivity Statistics | OBJ-003-S-O, OBJ-005-S-O, OBJ-007-S-O, OBJ-008-S-O | OBJ-003-S-O, OBJ-005-S-O, OBJ-007-S-O, OBJ-008-S-O | Yes | No test. The server takes any object, and knows the types of the resources of these. No test shows it with them. |
| Firmware Update | OBJ-006-S-O | OBJ-006-S-O | Yes | `a_push_ends_when_a_bootstrap_takes_its_server_away_or_the_endpoint_ends`, `a_package_goes_to_the_bootloader_whatever_the_time_it_takes` |
| OSCORE | – | OBJ-009-S-O | No | No OSCORE. |

## Bootstrap server

| What | 1.0.2 | 1.1.1 | Have | Shown by |
|---|---|---|---|---|
| Client initiated bootstrap | – | BOOT-001-BS-M | Yes | `a_client_is_configured_in_order_and_each_step_waits_for_the_one_before`, `leshans_client_is_configured_by_us_and_registers_with_us` |

## Rules of the text that we do not meet

The text of the specifications has more rules than appendix B. We know of no MUST that applies to what we have and that we do not meet, other than [where we differ on purpose](#where-we-differ-on-purpose) and those of RFC 7925 [below](#what-rfc-7925-has-and-ours-does-not), to which the specification only says SHOULD. "Core" and "Transport" are of 1.1.1 on the rest of this page.

### What RFC 7925 has, and ours does not

Transport 5.2.1 says that implementations SHOULD conform to RFC 7925, the profile of DTLS for small devices. That RFC has rules of its own, also some that are a MUST. We know of these that ours do not meet, on Tokio and on Embassy. Embassy has the client only, with pre-shared keys only, so what is about servers, certificates or raw public keys is about Tokio.

| Section | What it says | In the RFC | What we do |
|---|---|---|---|
| 4.4 | Cached information (RFC 7924), with certificates | REQUIRED | The certificates are sent in each handshake |
| 4.4.1 | The certificate of a server has its DNS name in the Subject Alternative Name and not in the Common Name, and has one name | MUST | Our client also takes one with several names, and the Common Name when there is no Subject Alternative Name, as Transport 5.2.8.3 lets a server have it |
| 4.4.2 | The name in the certificate of a client is an EUI-64 | MUST | Any name will do. The application of a server says which endpoint a certificate is of |
| 4.4.5 | A client can give a URL in place of its certificate, where the server is not constrained | MUST | It sends its certificate |
| 6 | A server answers an identity of a pre-shared key that it does not know with the alert decrypt_error (51) | MUST | Our server answers nothing, as for a wrong key, so that nobody can find out which identities there are (`an_unknown_identity_and_a_wrong_key_look_the_same`) |
| 6 | The alerts about certificates are not used with raw public keys | MUST NOT | Both sides use them there too, such as certificate_unknown (46) for a key that is not known (`a_client_whose_raw_public_key_is_not_known_is_told_so_at_once`, `a_client_refuses_a_server_with_another_raw_public_key`) |
| 7 | A constrained client can resume a session. A client whose server is constrained can do it with tickets (RFC 5077) | MUST | Each handshake is a whole one |
| 10 | The heartbeat of DTLS (RFC 6520), for messages that the server initiates | RECOMMENDED | There is none. A device behind a NAT can send Updates more often |
| 11 | What is not answered in a handshake is sent again after 9 seconds at first | RECOMMENDED | After 1 second, as RFC 6347, section 4.2.4.1, has it |
| 13 | There are only cipher suites with AEAD, and no encrypt-then-MAC | MUST | So it is until the application of a server turns on the cipher suites with CBC, which Transport 5.2.8 asks for. With these our server uses encrypt-then-MAC when the client has it |
| 15 | A client can negotiate a smaller maximum fragment length | MUST | It does not ask for one, and our server ignores such a request |
| 17 | A client answers an attempt to renegotiate with the alert no_renegotiation (100) | MUST | Neither side renegotiates, and the other side does not get that alert |
| 18 | A server answers a client that has no DTLS 1.2 with the alert protocol_version (70) | MUST | Our server answers nothing, so such a client only finds out when its time is over |
| 21 | A client that sends first does so before it has the end of the handshake (False Start) | RECOMMENDED | It waits for the end |

### Not tested

- That an alert of another DTLS implementation has the effect that the table in 5.2.9 of Transport gives it. Leshan's server sends none when it does not know the identity or has another key: it answers nothing, as ours. So a device with wrong credentials then bootstraps only once all attempts have failed. It sends one for a certificate that its authority has not signed, and there the test is only that the application gets it (`our_client_and_leshan_trust_the_same_authority`). The other alerts in the tests are made by hand: `an_alert_is_why_a_handshake_failed_but_does_not_end_it`, `a_device_whose_server_does_not_know_its_key_gets_another_from_the_bootstrap_server`, `an_endpoint_whose_server_does_not_know_its_key_asks_the_bootstrap_server`. So are the encrypted warnings of a session. An encrypted fatal one was tested without a network only (`an_alert_is_found_in_the_error_of_a_session_and_in_a_datagram`).
- That a device on Tokio notices a new IP address on macOS and Windows. A client without DTLS has to register again then (Transport 6.4.3; 1.0.2, 8.2.4), and ours does, over DTLS too: `a_device_with_a_new_address_registers_again`, `a_device_with_a_new_address_registers_again_in_a_new_session`, and on Embassy `a_new_address_registers_again`. In the tests on Tokio, which run on Linux, the test says which address the system picks. It notices within 30 seconds, or when it next sends. It cannot see an address that a NAT gives it, and finds that out when its next Update gets no answer.
- That the new connection to a server whose key a bootstrap has changed is a new DTLS session with the `Endpoint` on Embassy. With the `Client` there, and on Tokio, it is tested.
- That a device on Embassy is configured in a session that it has made to wait for its bootstrap server. The test there only shows that it makes one after each bootstrap (`an_endpoint_that_listens_keeps_a_session_with_the_bootstrap_server`). On Tokio it is tested.
- A handshake that the bootstrap server starts, and that somebody relays between it and the device, but for the simple cases: one that is passed on to the server itself, also with something else before its hello (`nobody_passes_for_a_device_by_sending_the_server_its_own_handshake`, `a_server_finds_its_own_handshake_behind_anything_else`). Not tested are records of other epochs, hellos in fragments, hellos that cross, several calls at once, a call that has just ended, and renegotiation.
- The Echo option with an implementation that uses it. Leshan 2.0.0-M18 does not: a client of ours that asks for it answers each Write, Execute, Create and Delete of Leshan's server with 4.01 (`leshan_does_not_send_the_echo_option_it_is_asked_for`), and Leshan's client cannot register or bootstrap with a server of ours that asks for it (`leshans_client_cannot_register_with_us_when_we_ask_for_the_echo_option`, `leshans_client_cannot_bootstrap_with_us_when_we_ask_for_the_echo_option`). Between our own client and servers it works in both directions (`our_client_and_our_server_can_both_ask_for_the_echo_option`).
- Bootstrap that a bootstrap server starts, with an implementation that is not ours. Leshan does not have it.
- That a bootstrap server that is not ours can write the Device, Connectivity Monitoring, Location and Connectivity Statistics objects of our client. Leshan's writes none of them.
- That our server can write the Access Control, Connectivity Monitoring, Location and Connectivity Statistics objects of a device.

## Where we differ on purpose

| Section | What the specification has | What we do, and why |
|---|---|---|
| Core 7.4.5 and B.1 | The list has the JSON of 1.0 as optional for a client. The text says that a client of 1.1 must not use it | A client that registers as 1.1 refuses it (4.06 or 4.15), as the text says. One that registers as 1.0 has it |
| Core 6.3.5 | The arguments of an Execute may be in SenML, and nothing says how they look in it. 1.2 has only plain text again | Our client takes each as an instance of the resource, with the digit as its ID: `[{"bn":"/3/0/4/","n":"0","vs":"a"},{"n":"5"}]` is `0='a',5` (`the_arguments_of_an_execute_may_be_in_senml`). We know of no other implementation that sends any, and our server sends plain text |
| Transport 6.7 | A Register with a parameter that the server does not know may get 4.00 | Our server skips it. Other implementations send parameters of their own, as Leshan's client can (`what_leshan_registers_with_is_read`) |
| Transport 5.7 | A client and a server can verify that an operation is fresh, for which they should have the Echo option | They can, once the application sets `fresh_within`, which is off by default: a peer that does not know the option can then do nothing of this. A client does it for a Write, a Write-Composite, an Execute, a Create and a Delete (`what_changes_something_is_done_only_with_an_echo_option_when_that_is_turned_on`), and for a Bootstrap-Write, a Bootstrap-Delete and a Bootstrap-Finish (`what_a_bootstrap_server_changes_is_done_only_with_an_echo_option_when_that_is_turned_on`). A server does it for a Register, an Update, a De-register and a Send (`what_a_client_asks_is_done_only_with_an_echo_option_when_that_is_turned_on`), and a bootstrap server for a Bootstrap-Request (`a_bootstrap_request_counts_only_with_an_echo_option_when_that_is_turned_on`). A request in blocks shows it with its first block and with its last, which has it done, so it is not done later than that time either (`a_register_whose_last_block_is_held_back_does_not_register_again`, `a_large_write_whose_last_block_is_held_back_is_not_done`). The blocks between are not checked: one that is late only fills in a body that is not done without the last, but an object that takes a firmware package in pieces gets it. When the blocks take longer than the time set, our side sends the last once more with a new value, and a peer that does not may never get a large body through. While it is off, someone on the path who holds back such a request can deliver it later, for as long as the DTLS session lasts and its window allows |
| Transport 5.6 and 5.7 | The Echo and Request-Tag options are those of draft-ietf-core-echo-request-tag-02, of June 2018, which gives them no numbers yet, and an Echo value 4 to 40 bytes | We go by RFC 9175, which the draft became: Echo is option 252, with 1 to 40 bytes, and Request-Tag is option 292 |
| Core E.2 | A client registers again once the Disable Timeout (`/1/x/5`) has passed | After four Disables in a short time it waits longer, so that there is one registration a minute. Without DTLS anyone who forges the server's address could have a device register all the time |
| Core E.2 | The TLS-DTLS Alert Code (`/1/x/11`) has the most recent alert that came from the server | One that is not encrypted may be from anyone, and nobody should be able to have a device notify its servers without a limit. So during a handshake, which takes 60 seconds at most, the resource still has the alert from before. Once the handshake is done, has failed, or has ended because the network changed, it has the last one that came (`nobody_can_stop_a_handshake_with_a_forged_alert`, `a_warning_is_not_why_a_handshake_of_the_device_failed_and_hides_nothing`, `an_alert_of_a_handshake_that_a_new_address_ends_is_noted`, `an_alert_of_a_handshake_that_a_change_of_the_network_ends_is_noted`). It does not get one of a handshake that the device gives up for another reason, such as when it has no more to say to the server. In a session one that is not encrypted is ignored, as RFC 6347, section 4.1.2.7, has it for invalid records |
| Core 6.2 and E.2 | A server sets the Lifetime (`/1/x/1`), and there is no shortest one | A server that writes less than 20 seconds, other than 0, gets 4.00, and the Lifetime stays as it is. One message would otherwise have the device send Updates all the time. A bootstrap server and the application can set less. The client then still renews the registration at most once each 10 seconds, and registers again when it is over by then (`with_a_very_short_lifetime_the_client_registers_each_10_seconds_and_no_request_hurries_it`) |
| Core 5.2.2 and 5.2.3 | What is about an object or a resource that is not supported is silently ignored, when possible | A resource that is not known is left out of a Write of an instance and of a Create. A request for one that is not there, or for such an object, gets 4.04, so that the server knows, as table 6.7 of Transport has it |
| Core 5.1.2 | The grammar of `gt` and `lt` has no sign | We take and send negative numbers. A temperature can be below zero |
| Core 6.4.2 and 8.2.2 | A notification is sent when its conditions are met, and one of an object or an instance has all its resources that can be read | When an object cannot say one of them now, the server is notified without it, rather than not at all (`a_notification_of_an_instance_or_object_leaves_out_what_cannot_be_read_now`). The client asks for it again each half a minute, and notifies the server once it is there. A Read, and the request to observe, are refused, as the server sees that (`an_instance_is_not_observed_when_one_of_its_values_cannot_be_read`) |
| Core 6.2.1.1 | A client gives up on a server when all its attempts have failed | It tries again after a day, so that an outage does not lose the server for good. `last_resort` in the configuration turns that off |
| Core 6.1.3.3; 1.0.2, 5.2.3.3 and 5.2.3.4 | A client purges the account of its bootstrap server after the time in `/0/x/12` | An `Endpoint` does, on Tokio and on Embassy, and has the application store it (`the_account_of_the_bootstrap_server_goes_by_itself_and_that_is_stored`). How long a restart took only the application can know, so it says how much is left, with `keep_account_for` (`after_a_restart_the_account_goes_when_the_application_says`). If it does not, the whole time begins again once a server has accepted the device (`after_a_restart_the_time_begins_once_a_server_has_accepted_the_device`). An application that uses a `Bootstrap` by itself purges the account itself. The account also stays while the device has none of another server, as it could reach nobody without it |
| Core 6.1.4 | A device bootstraps when it can register with none of its servers | It does so when one of them has failed. That is what `/1/x/16` says, which is for each server and true by default (6.2.1.1). Set to false for a server, that one is no reason to bootstrap. A device of 1.0, which has no such resource, goes by all of them |
| Transport 5.2.9 | After some DTLS alerts a client cannot recover by itself | It goes to its bootstrap server, where `/1/x/16` allows it, and goes on trying with the credentials that it has (`an_alert_about_the_credentials_never_ends_the_attempts`). Before a handshake is done anyone can forge an alert. So one that is not encrypted does not end the handshake, which goes on for its 60 seconds (`nobody_can_stop_a_handshake_with_a_forged_alert`, `nobody_can_stop_a_handshake_of_the_device_with_a_forged_alert`), and alerts do not make bootstraps more frequent than their limits (`alerts_that_somebody_forges_change_neither_the_accounts_nor_the_attempts`). One that is not why the handshake failed, such as a warning, never leads to a bootstrap (`an_alert_that_ended_nothing_is_noted_and_never_leads_to_a_bootstrap`). A forged one in an outage can still have the device bootstrap sooner, and a server whose account that writes again waits for its Initial Registration Delay (`a_bootstrap_after_a_forged_alert_costs_what_any_does`) |
| 1.0.2, 5.2.3.4 | A bootstrap server may configure a device that did not ask | Our client takes that only when the application turns it on, as someone who can forge a message could do it too |
| 1.0.2, 7.1.6 | When the bootstrap server starts DTLS, the name that it asks for (SNI), the endpoint name, the identifier of the credential and the Server URI are equal | The first three are where they can be. Our server takes only a device whose credentials are those of the endpoint that it means (`a_server_takes_no_other_device_than_the_one_it_connects_to`), and asks for that name when it is a DNS name (`a_server_asks_a_device_for_its_endpoint_name_with_each_kind_of_credentials`). With a pre-shared key that is its identity. A device goes by the credentials of its bootstrap account alone, and does not look at the name that it is asked for. Its Server URI is that of the bootstrap server, or it could not connect there itself |
| Core 8.1.2.2 | The rights to an instance go with it | The last instance of the Access Control object stays when a server deletes what it is about. Without any, each server would have all rights, and one server would have brought that about for all (`the_last_rights_stay_when_what_they_are_about_is_deleted`) |
| Transport 5.2.5 | The rights of a server go when a bootstrap server deletes its account | They go when the bootstrap is done, and not when the account is there again then, as a bootstrap server that writes the same accounts once more would take away all rights there are. A bootstrap that would leave no rights is refused (4.06), unless the bootstrap server has asked for that (see Core 6.1.7.6) (`a_bootstrap_is_refused_that_would_take_all_rights_away_by_the_way`). An object that the application has as not configurable keeps all of its rights (`rights_that_are_not_configurable_stay_whatever_a_bootstrap_deletes`) |
| Transport 5.2.5, point 2 | An instance that only the server of a deleted account could get to is deleted | Not that of an object that can have no other, such as Firmware Update, Connectivity Monitoring, Location and Connectivity Statistics: no server made it, and a device that gets another server would lose its firmware updates though nobody deleted them. Only the rights to it go, so that no server gets to it until a bootstrap server writes some (`what_the_device_brings_stays_without_rights_when_its_server_goes`). An instance that the bootstrap server writes, or has rights to for others, stays too, also when it did that before it deleted the account (`what_a_bootstrap_server_wrote_stays_when_its_server_goes`, `an_instance_stays_with_new_rights_whenever_these_are_written`) |
| Core 6.1.7.5 and 6.1.7.6; 1.0.2, 5.2.7.4 and 5.2.7.5 | A bootstrap server writes any object, and its Delete of everything removes all instances but the Device object and its own account | All objects of this project do that. One that the application writes does only when it says that it is `configurable`, as only the application knows what it can take, and it should not lose what it has with an update of this library. Otherwise a Bootstrap-Write or Bootstrap-Delete of it gets 4.00, and a Delete of everything leaves it. That is also so for one that has ours inside and passes on only its definition (`an_object_that_passes_on_only_the_definition_of_ours_is_refused_at_once`) |
| Core 6.1.7.5; 1.0.2, 5.2.7.4 | A client writes what a Bootstrap-Write has | Not what only the device can know, which an object marks as `fixed`. An optional one is skipped in a write of the instance, as one that is not supported, and gets 4.00 by itself (`what_only_the_device_knows_is_not_written`). Of ours that is the Current Time of Device, also when the application lets a server set the clock, as that can fail and cannot be undone when the bootstrap is refused in the end, and all of Firmware Update, whose mandatory resources get 4.00 in any write: a package, a URI or a state would begin an update that no server has asked for. A bootstrap server makes that object with a write that has no values (`a_bootstrap_makes_and_deletes_the_firmware_object_and_begins_no_update`). In a write of the whole Device object, what it leaves out stays, but for the UTC Offset and the Timezone: the device could not get its serial number back. In one of the whole Connectivity Monitoring object the mandatory resources that it leaves out stay, also after a Delete, as the device knows those itself: the bearers, the signal strength and the IP addresses |
| Core 6.1.7.6 | A bootstrap server can delete any instance of the Access Control object, so also each by itself until there is none | Our client answers those Deletes with 2.02, and refuses the Bootstrap-Finish (4.06) when none is left that way. A server can take away one meanwhile, so the bootstrap server need not know which one is the last. It opens the device to every server with a Delete of `/2` or `/` instead, after which it writes no rights and gets no error that may be about them (`a_server_that_deletes_during_a_bootstrap_does_not_open_the_device`, `a_refused_write_of_rights_does_not_open_the_device`) |
| 1.0.2, 7.1.9 | A client compares the name or the IP address of its server with the certificate, also when it knows that certificate in full | It does not then, as 1.1.1 has it (Transport 5.2.8.3). The certificate has to be exactly the one that it knows |
| Transport 5.2.8.7 | With the usages 1 and 3, what is stored may be the public key of the server's certificate, which has to match. Nothing is said of the name there | The certificate also has to have the name of the server when only its key is known, or the hash of that (`a_certificate_that_is_known_by_its_key_alone_needs_the_name`). Transport 5.2.8.3 does without the name only when the certificate itself matches, and we take the stricter of the two. **For a server whose certificate has no name, the account has to have the certificate itself, or the hash of all of it.** The same goes when the bootstrap server connects to the device: its certificate then has to have the host of its account, or the name in `/0/x/14` (`a_server_that_connects_and_is_known_by_its_key_alone_needs_the_name`). With usage 3 nobody has to have signed it even then: 5.2.8.3 asks for path validation beside the name, but 5.2.8.7 says that this usage has none |
| Transport 5.2.1, by RFC 7925, section 16 | A client should have the Extended Master Secret (RFC 7627) | Our clients and servers have it, and **a peer without it cannot connect**, whatever the credentials are. Without it the keys of a session are not tied to its handshake, which has led to attacks |
| Transport 5.2.8.1 to 5.2.8.3; 1.0.2, 7.1.7 to 7.1.9 | A server has the cipher suites TLS_PSK_WITH_AES_128_CBC_SHA256, and TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256 with raw public keys or certificates | Our server has them, but only once the application turns them on, with the feature `cbc` and `with_weak_cbc_cipher_suites`. Until then a device that has no other cannot connect (`a_server_takes_a_cipher_suite_with_cbc_only_when_it_is_told_to`). They are open to attacks that the others are not (RFC 7457). For these 1.1.1 says that a client should not use TLS_PSK_WITH_AES_128_CBC_SHA256. It names only that one, also in the sections on raw public keys and certificates. When they are on, a client that has another suite gets that one (`a_client_with_a_better_cipher_suite_than_cbc_gets_that`) |
| Transport 5.2.8.3 and 5.2.8.4; Core E.1; RFC 7252, section 9.1.3 | A client sets the SNI extension with certificates. SNI (`/0/x/14`) has the name to use. By RFC 7252 devices SHOULD support SNI whatever the credentials, so that a host with several servers knows which keys to use | With a name in SNI ours asks for that, with every kind of credentials. Without one it asks for the host in the Server URI, if that is a DNS name, but only with certificates (`without_a_name_in_its_account_a_device_asks_for_the_host_only_with_a_certificate`): with pre-shared keys and raw public keys it does not do by itself what that SHOULD is for. 5.2.8.1 and 5.2.8.2 ask for no name with those, anyone on the way can read it, and a server that needs it can have its name in SNI. An IP address cannot be in the extension (RFC 6066, section 3), so nothing is asked for then. With certificates an address in SNI still has to be in that of the server. An account with credentials and anything else in SNI, also an address with a dot at its end, is refused, as a server that is not asked for as was said may be the wrong one (`whatever_an_account_has_as_a_name_a_handshake_begins_or_the_account_is_refused`). On Tokio the error names the resource. Version 0.1.0 did not look at SNI, so there such an account with a pre-shared key worked, and one that a device has stored does not any more. When a bootstrap server writes one, its Bootstrap-Finish gets 4.06, and the device keeps the accounts that it has (`an_account_with_a_name_that_no_server_can_be_asked_for_is_refused`) |
| Transport 5.2.8.3, by RFC 5280, section 4.2.1.10 | The name constraints of an authority say nothing of names of another form, which are valid | Such a name does not count, for a server and for a client: below an authority with constraints only DNS names and IP addresses do, each when the constraints are about them. Otherwise an authority that may sign for some DNS names could name any server in a URI |
| 1.0.2 and 1.1.1 | No limits to what a peer can send | There are limits to sizes and counts, so that nobody can fill the memory. What is over one is refused, with 4.13 for a body, or 5.00 for attributes at too many paths. The configuration sets them |

## What is not planned

SMS, smartcards, LoRaWAN and the non-IP transport of 3GPP. All are optional, and conformance does not need them. CoAP over TCP, OSCORE and certificate enrollment (EST) are optional and not there either.
