# Core 1.1.1

LwM2M 1.1.1, Core Specification, rule by rule: sections 5 to 8, and appendices C, D, G and H. The objects of appendix E have [a page of their own](core-objects.md). [CONFORMANCE.md](../CONFORMANCE.md#rules-of-the-text) says how to read this, and has the totals. `scripts/conformance.sh "Core 1.1.1"` runs the tests.

The rules are in our own words. "1.0.2" is the section of LwM2M 1.0.2 with the same rule, or with one that differs only in what 1.1 added, such as SenML beside TLV. `scripts/conformance.sh "LwM2M 1.0.2, section 5.3.1"` finds the rows by it. "–" is for a rule that is new in 1.1, or that 1.0.2 has in another way. What 1.0.2 has instead, or says less of, is in the last column, with its section where the second column does not have it. How a request or an answer looks in CoAP is in Transport, and not here.

"Server" is an LwM2M server, and not a bootstrap server unless it says so. What an object of the application has to see to itself is in the last column: this project calls it, and cannot do more.

## 5.1 Attributes

| Rule | 1.0.2 | What it says | For | Have | Shown by |
|---|---|---|---|---|---|
| 5.1.1-1 | 5.1.1 | An attribute that is set at an instance prevails over the same one at its object | Client | Yes | `the_nearest_level_sets_an_attribute_and_the_server_object_the_rest` |
| 5.1.1-2 | 5.1.1 | One that is set at an object or an instance is for all that is below, where nothing nearer sets it | Client | Yes | `the_nearest_level_sets_an_attribute_and_the_server_object_the_rest` |
| 5.1.1-3 | 5.1.1 | One that is set at a resource prevails over those of its instance and its object | Client | Yes | `the_nearest_level_sets_an_attribute_and_the_server_object_the_rest` |
| 5.1.1-4 | – | One that is set at a resource instance prevails over that of its resource | Client | Yes | `an_attribute_of_a_resource_instance_prevails_over_that_of_its_resource` |
| 5.1.1-5 | 5.1.1 | The value of an attribute is that of one server | Client | Yes | `each_server_has_attributes_of_its_own` |
| 5.1.2-1 | 5.1.2 | `dim` is how many instances a resource has, from 0 to 255 | Client | Partly | `a_discover_lists_what_there_is`, `a_discover_says_of_a_resource_with_more_than_255_instances_how_many_it_has`. One with more than 255 has its true number, although the table ends there: a number that is wrong would tell the server less |
| 5.1.2-2 | 5.2.7.3 | `ssid` has the Short Server ID, in a Bootstrap-Discover | Client | Yes | `deleting_everything_leaves_the_bootstrap_account_and_what_is_fixed` |
| 5.1.2-3 | – | `uri` has the URI of the server, in a Bootstrap-Discover | Client | Yes | `deleting_everything_leaves_the_bootstrap_account_and_what_is_fixed` |
| 5.1.2-4 | 5.1.2 | `ver` has the version of an object, and without it that is 1.0 | Both | Yes | `a_register_has_the_lifetime_and_the_versions_of_the_objects`, `a_discover_lists_what_there_is`, `what_leshan_registers_with_is_read`, `the_examples_of_a_discover_are_read` |
| 5.1.2-5 | 5.2.7.3, 5.3.1 | `lwm2m` has the version of LwM2M | Both | Yes | `a_register_is_written_as_each_version_has_it`, `deleting_everything_leaves_the_bootstrap_account_and_what_is_fixed`, `the_examples_of_a_bootstrap_discover_are_read` |
| 5.1.2-6 | 5.1.2 | The answer to an Observe has the value there is, and counts as the first notification | Client | Yes | `a_change_is_notified_with_the_token_and_the_next_number`, `a_change_waits_until_pmin_is_over_and_is_sent_then` |
| 5.1.2-7 | 5.1.2 | Each notification starts the times of `pmin` and `pmax` again | Client | Yes | `a_change_waits_until_pmin_is_over_and_is_sent_then`, `pmax_notifies_without_a_change` |
| 5.1.2-8 | 5.1.2 | A change is notified once a condition for the value is met and `pmin` is over | Client | Yes | `thresholds_and_steps_decide_what_is_a_change`, `a_change_waits_until_pmin_is_over_and_is_sent_then` |
| 5.1.2-9 | 5.1.2 | A `pmax` that is smaller than `pmin` is ignored | Client | Yes | `a_pmax_that_is_the_same_as_pmin_counts_in_1_0_only`. What counts then is a [question of reading](../CONFORMANCE.md#questions-of-reading) |
| 5.1.2-10 | 5.1.2 | The conditions for the value count only when `lt` is smaller than `gt`, and `lt` with twice `st` is too | Client | Yes | `thresholds_and_steps_decide_what_is_a_change`. For those that several requests have set |
| 5.1.2-11 | 5.1.2 | One Write-Attributes that has them otherwise is refused | Client | Yes | `attributes_are_kept_where_they_are_written_and_discovered`, `what_does_not_fit_together_is_refused`. In 1.0.2 it only should be |
| 5.1.2-12 | – | Once `epmax` is over, the client looks whether a notification is due | Client | Yes | `the_evaluation_periods_say_when_to_look` |
| 5.1.2-13 | – | `epmin` is smaller than `epmax` | Client | Yes | `what_does_not_fit_together_is_refused`. Two that several requests have set, and that do not fit, do not count |
| 5.1.2-14 | – | The attributes should do what the CoRE draft on dynamic links says, but for `epmin` and `epmax` | Client | Yes | `each_notification_begins_all_conditions_again`, `thresholds_and_steps_decide_what_is_a_change`, `a_step_counts_from_the_last_value_notified`, `a_malformed_query_is_refused`. Compared with version 07, that the text names. Where the draft and the table in 5.1.2 differ we go by the table: a `pmin` or a `pmax` of 0, and a `pmax` that is not greater than `pmin`, are no error; a step counts from the last value notified, also when `st` is set after that; and a notification that waits for `pmin` is sent also when the value is as it was before. `band` is not in the table, and is refused |
| 5.1.2-15 | 5.1.2 | A server has all attributes for notifications | Server | Yes | `a_query_reads_back_as_it_is_written`, `each_operation_is_sent_and_answered_as_the_specification_has_it`, `leshan_keeps_attributes_and_discovers_them` |
| 5.1.2-16 | 5.1.2 | A client waits for `pmin` between two notifications, and sends one that came sooner as soon as it is over | Client | Yes | `a_change_waits_until_pmin_is_over_and_is_sent_then`. `a_long_pmin_is_kept_when_every_notification_is_confirmed`. A server that makes `pmin` longer after a notification that is not confirmable can get one notification sooner, as one has to be confirmable each day: see the [questions of reading](../CONFORMANCE.md#questions-of-reading) |
| 5.1.2-17 | 5.1.2 | Without a `pmin` the Default Minimum Period of the Server object counts | Client | Yes | `the_nearest_level_sets_an_attribute_and_the_server_object_the_rest` |
| 5.1.2-18 | 5.1.2 | When `pmax` is over, a notification is sent | Client | Yes | `pmax_notifies_without_a_change` |
| 5.1.2-19 | 5.1.2 | Without a `pmax` the Default Maximum Period of the Server object counts, and without that there is none | Client | Yes | `the_nearest_level_sets_an_attribute_and_the_server_object_the_rest`, `a_pmax_that_is_ignored_leaves_none` |
| 5.1.2-20 | – | A `pmax` of 0 is ignored | Client | Yes | `a_pmax_that_is_ignored_leaves_none` |
| 5.1.2-21 | – | So is one that is the same as `pmin` | Client | Yes | `a_pmax_that_is_the_same_as_pmin_counts_in_1_0_only`. In 1.0.2 it counts |
| 5.1.2-22 | 5.1.2 | The server is notified each time that the value crosses `gt`, or `lt` | Client | Yes | `thresholds_and_steps_decide_what_is_a_change`. In either direction, although [two examples of Transport](../CONFORMANCE.md#where-we-differ-on-purpose) have it otherwise |
| 5.1.2-23 | 5.1.2 | The server is notified when the value differs from the last one notified by `st` or more | Client | Yes | `thresholds_and_steps_decide_what_is_a_change`, `a_step_counts_from_the_last_value_notified` |
| 5.1.2-24 | – | A client waits for `epmin` between two looks | Client | Yes | `the_evaluation_periods_say_when_to_look` |
| 5.1.2-25 | 5.1.2 | An attribute is only for a resource that can be read. `gt`, `lt` and `st` are only for a number, and are set only at a resource or an instance of one | Client | Yes | `attributes_are_kept_where_they_are_written_and_discovered`, `thresholds_are_only_for_resources_and_their_instances` |
| 5.1.2-26 | – | Each attribute is written as the table has it, with digits only | Both | Partly | `a_query_reads_back_as_it_is_written`, `a_malformed_query_is_refused`. `gt` and `lt` can be [negative](../CONFORMANCE.md#where-we-differ-on-purpose) too |

## 5.2 Compatibility

| Rule | 1.0.2 | What it says | For | Have | Shown by |
|---|---|---|---|---|---|
| 5.2.1-1 | – | A server takes clients of its own version | Server | Yes | `what_leshan_registers_with_is_read`, `leshans_client_registers_with_us_over_ipv4` |
| 5.2.1-2 | – | It should take those of all versions with the same major number | Server | Yes | `a_version_1_0_client_registers_and_turns_queue_mode_off`, `a_client_of_a_later_1_x_registers`, `a_client_of_a_later_1_x_is_read_as_one_of_1_1`. One of a later 1.x is spoken to as 1.1. One of another major version gets 4.12 (`a_wrong_register_is_refused`) |
| 5.2.2-1 | – | What is about an object that is not supported is silently ignored, when possible | Both | Partly | `what_is_not_there_or_cannot_be_read_says_so`, `a_send_loses_only_the_values_of_objects_with_versions_that_cannot_be_read`. Our client answers 4.04, [on purpose](../CONFORMANCE.md#where-we-differ-on-purpose) |
| 5.2.3-1 | – | What is about an optional resource that is not supported is silently ignored, when possible | Both | Partly | `an_instance_is_replaced_or_updated`, `what_is_not_there_or_cannot_be_read_says_so`. It is, beside others in a payload. A request for only such a resource gets 4.04, on purpose too |

## 6 Interfaces

| Rule | 1.0.2 | What it says | For | Have | Shown by |
|---|---|---|---|---|---|
| 6-1 | 5 | A Bootstrap-Write is written whether the instance or resource is there or not, and whatever the rights are | Client | Partly | See 6.1.7.5-1. `a_resource_is_written_where_it_is_and_where_it_is_not`, `a_bootstrap_server_writes_what_the_others_can_only_read` |
| 6-2 | 5 | The bootstrap server says with a Bootstrap-Finish that it is done | Bootstrap server | Yes | `a_client_is_configured_in_order_and_each_step_waits_for_the_one_before` |

## 6.1 Bootstrap Interface

| Rule | 1.0.2 | What it says | For | Have | Shown by |
|---|---|---|---|---|---|
| 6.1-1 | 5.2 | A client has at least one way to bootstrap | Client | Yes | `a_device_from_the_factory_gets_a_server_to_register_with` |
| 6.1-2 | – | A bootstrap server can be asked by a client | Bootstrap server | Yes | `the_client_of_this_workspace_ends_up_with_the_configuration`, `leshans_client_is_configured_by_us_and_registers_with_us`. 1.0.2 (5.2) wants a bootstrap server to start one itself too, which ours does ([BOOT-005-S-M](../CONFORMANCE.md#bootstrap-1)) |
| 6.1.1-1 | 5.2.1 | To use a bootstrap server, a client has its account from before | Client | Yes | `a_device_with_no_account_of_a_bootstrap_server_cannot_bootstrap` |
| 6.1.2-1 | 5.2.2 | After a bootstrap the client has the account of at least one server | Client | Yes | `a_configuration_that_is_not_consistent_can_be_corrected`. Else the Bootstrap-Finish gets 4.06 |
| 6.1.2-2 | 5.2.2 | It should have the account of a bootstrap server | Client | Does not apply | The application says which accounts a device begins with |
| 6.1.2-3 | 5.2.2 | The Security and the Server instance of an account have the same Short Server ID, which no other account has | Client | Yes | `a_configuration_that_is_not_consistent_can_be_corrected` |
| 6.1.2-4 | 5.2.2 | A client has at most one account of a bootstrap server | Client | Yes | `a_new_bootstrap_account_takes_the_place_of_the_one_there_is` |
| 6.1.2-5 | 5.2.2 | What comes in a bootstrap is taken without access control | Client | Yes | `a_bootstrap_server_writes_what_the_others_can_only_read`, `a_bootstrap_server_writes_and_reads_access_rights` |
| 6.1.3.2-1 | 5.2.3.2 | All that is said of a smartcard: to read it, to notice that it changed or is gone, and to have a secure channel to it | Client | Does not apply | No smartcard, which is optional |
| 6.1.3.3-1 | – | A client should give its name when it asks for a bootstrap | Client | Partly | `the_parameters_are_written_as_each_version_has_them`. The application can leave it out, as 1.1 allows when the server knows the client by its credentials. 1.0.2 (5.2.3.3 and 5.2.7.1) has the name always, and as 1.0 there is no request without it |
| 6.1.3.3-2 | 5.2.3.3 | The bootstrap server sends a Bootstrap-Finish when it has sent all | Bootstrap server | Yes | `a_client_is_configured_in_order_and_each_step_waits_for_the_one_before` |
| 6.1.3.3-3 | 5.2.3.3 | A bootstrap has failed when no Bootstrap-Finish came within the EXCHANGE_LIFETIME | Client | Yes | `a_session_that_ends_half_way_changes_nothing_and_is_tried_again`. It counts from the last request, as 1.0.2 has it. Twice the EXCHANGE_LIFETIME after the first it has failed in any case |
| 6.1.3.3-4 | 5.2.3.3 | When the client has the Bootstrap-Finish and what it got is consistent, the answer is 2.04 | Client | Yes | `a_configuration_that_is_not_consistent_can_be_corrected` |
| 6.1.3.3-5 | 5.2.3.3 | After a bootstrap that failed the account of the bootstrap server is as it was | Client | Yes | `a_session_that_ends_half_way_changes_nothing_and_is_tried_again`, `a_new_bootstrap_account_that_is_taken_back_leaves_the_one_there_was` |
| 6.1.3.3-6 | 5.2.3.3 | The account of the bootstrap server goes after the time in its Timeout resource | Client | Yes | `the_account_of_the_bootstrap_server_goes_when_its_time_is_over`, `the_account_of_the_bootstrap_server_goes_also_when_there_is_no_other`. After a restart the application [says how much is left](../CONFORMANCE.md#where-we-differ-on-purpose) |
| 6.1.3.3-7 | 5.2.3.3 | Without that resource, or with 0, it stays | Client | Yes | `an_account_without_a_timeout_stays` |
| 6.1.3.3-8 | 5.2.3.3 | The keys of that account should be hard to guess and of one device only | Client | Does not apply | The keys are the application's |
| 6.1.3.3-9 | 5.2.3.3 | A new account of the bootstrap server has taken the place of the old one before the Bootstrap-Finish is answered | Client | Yes | `a_new_bootstrap_account_takes_the_place_of_the_one_there_is`, `objects_change_once_the_changes_are_stored` |
| 6.1.3.3-10 | 5.2.3.3 | If that cannot be, the answer is 4.06 and the old one stays | Client | Yes | `a_configuration_that_is_not_consistent_can_be_corrected`, `a_bootstrap_whose_changes_are_not_stored_has_failed` |
| 6.1.3.4-1 | – | A server has the client bootstrap with an Execute of the Bootstrap-Request Trigger | Client | Yes | `a_server_can_have_the_device_bootstrap`, `a_server_moves_the_device_to_another_with_the_bootstrap_trigger` |
| 6.1.4-1 | 5.2.4 | A client takes the steps to bootstrap in their order: first what it has from the factory | Client | Yes | `a_device_from_the_factory_gets_a_server_to_register_with`, `a_device_without_servers_bootstraps_and_registers_in_the_order_it_is_given` |
| 6.1.4-2 | 5.2.4 | Until it has tried that, it ignores a bootstrap that a server starts | Client | Yes | `the_bootstrap_server_cannot_start_before_the_device_has_tried_its_accounts` |
| 6.1.4-3 | 5.2.4 | With servers from the factory, it registers with these | Client | Yes | `servers_register_in_their_order_and_those_without_one_at_once` |
| 6.1.4-4 | – | When none of the servers takes it, or it has none, it asks for a bootstrap | Client | Yes | `the_device_bootstraps_when_all_servers_fail_whatever_they_say`, `a_device_without_servers_bootstraps_and_registers_in_the_order_it_is_given`. It does so too when one has failed that [wants it](../CONFORMANCE.md#where-we-differ-on-purpose) (6.2.1.1-8). In 1.0.2 (5.2.4) it asks only when the bootstrap server has not started one within the ClientHoldOffTime. We wait for that in both versions (`a_bootstrap_waits_for_the_hold_off_time`) |
| 6.1.4-5 | – | A server can start one as long as the client has the account of a bootstrap server | Client | Yes | `a_server_can_have_the_device_bootstrap`, `a_bootstrap_that_the_application_wants_does_not_come_once_the_account_is_gone`. In 1.0.2 (5.2.4) it is the bootstrap server that starts it (`the_bootstrap_server_can_start_once_the_device_lets_it`) |
| 6.1.5-1 | – | A bootstrap needs a secure connection | All | Yes | `our_client_is_configured_by_leshan_over_dtls_and_registers_with_the_key_it_got`, `a_device_registers_with_the_key_it_is_given`, `an_endpoint_bootstraps_and_each_server_gets_its_own_key`. DTLS, on Embassy with the feature `dtls`. An account without keys is for a network that is secure by itself (Transport 5.3). What 1.0.2 (5.2.5) also wants is on [its page](lwm2m-1.0.2.md) |
| 6.1.6-1 | 5.2.6 | What is not consistent is reported with an error to the Bootstrap-Finish | Client | Yes | `a_configuration_that_is_not_consistent_can_be_corrected`, `access_rights_for_several_servers_need_an_access_control_object` |
| 6.1.7.1-1 | – | The format that a client prefers in a bootstrap is SenML JSON, SenML CBOR or TLV | Client | Yes | `the_parameters_are_written_as_each_version_has_them` |
| 6.1.7.1-2 | – | A bootstrap server takes no other | Bootstrap server | Yes | `malformed_parameters_are_refused`, `the_account_of_a_server_is_written_whole_in_the_format_the_client_prefers` |
| 6.1.7.3-1 | 5.2.7.3 | A Bootstrap-Discover lists the objects and instances that there are, also those of the Security object, with the version of LwM2M | Client | Yes | `deleting_everything_leaves_the_bootstrap_account_and_what_is_fixed`, `leshans_client_says_what_it_has_before_and_after_it_is_configured` |
| 6.1.7.3-2 | – | The Security instance of a server has its Short Server ID and its URI | Client | Yes | `deleting_everything_leaves_the_bootstrap_account_and_what_is_fixed`. In 1.0.2 (5.2.7.3) only the Short Server ID |
| 6.1.7.3-3 | 5.2.7.3 | The Server instance has its Short Server ID, and the Security instance of the bootstrap server has none | Client | Yes | `deleting_everything_leaves_the_bootstrap_account_and_what_is_fixed` |
| 6.1.7.3-4 | 5.2.7.3 | `/` is for all objects | Client | Yes | `deleting_everything_leaves_the_bootstrap_account_and_what_is_fixed` |
| 6.1.7.4-1 | – | A Bootstrap-Read is of the Server or the Access Control object, and an error for any other | Client | Yes | `only_the_server_and_the_access_control_objects_can_be_read`. Transport 6.4.2 has [only the second of the two](../CONFORMANCE.md#questions-of-reading) |
| 6.1.7.4-2 | – | A bootstrap server asks for no other | Bootstrap server | Yes | `what_cannot_be_asked_is_an_error`. Transport 6.4.2 has [only the second of the two](../CONFORMANCE.md#questions-of-reading) |
| 6.1.7.4-3 | – | Without an instance, all of the object are in the answer | Client | Yes | `only_the_server_and_the_access_control_objects_can_be_read` |
| 6.1.7.4-4 | – | Optional resources that the server does not know are silently ignored | Bootstrap server | Yes | `a_client_is_asked_what_it_has_before_it_is_configured`. The application gets them with the others |
| 6.1.7.5-1 | 5.2.7.4 | The client writes what a Bootstrap-Write has, whether it is there or not | Client | Partly | `a_resource_is_written_where_it_is_and_where_it_is_not`, `a_bootstrap_server_sets_the_clock_and_what_only_the_device_knows_stays`, `a_bootstrap_server_writes_every_resource_of_the_firmware`. What only the device can say, such as the State of an update, is taken too, and [the value is that of the device](../CONFORMANCE.md#questions-of-reading). By itself it makes no instance that is not there (`no_instance_is_made_or_changed_by_a_write_of_what_only_the_device_knows`). Not [what an object of the application refuses](../CONFORMANCE.md#where-we-differ-on-purpose) |
| 6.1.7.5-2 | 5.2.7.4 | Optional resources that it does not support are silently ignored | Client | Yes | `several_instances_are_written_at_once_and_each_is_replaced`, `a_bootstrap_server_sets_the_clock_and_what_only_the_device_knows_stays` |
| 6.1.7.5-3 | 5.2.7.4 | Optional ones that it supports and that are not in the payload are not made | Client | Partly | `several_instances_are_written_at_once_and_each_is_replaced`, `a_whole_write_takes_away_what_a_server_configures_and_not_what_the_device_says`, `an_instance_that_is_written_whole_has_no_rights_but_those_in_it`, `a_whole_bootstrap_write_forgets_the_package_and_not_how_the_device_can_fetch`. An object of the application that has no `replace` keeps those that it had (`a_write_that_leaves_a_value_out_is_done_also_when_the_object_cannot_clear_it`). In our objects what the device says of itself stays, which is [no gap](../CONFORMANCE.md#questions-of-reading) |
| 6.1.7.5-4 | 5.2.7.4 | Without an instance in the request, the payload says which | Client | Yes | `several_instances_are_written_at_once_and_each_is_replaced`, `a_write_that_cannot_be_done_is_refused_and_leaves_no_trace` |
| 6.1.7.6-1 | 5.2.7.5 | A Bootstrap-Delete of everything takes all instances | Client | Partly | `a_delete_of_everything_takes_the_instances_of_all_our_objects_but_the_device`, `a_delete_of_everything_takes_what_an_application_can_delete`. An object of the application can [refuse](../CONFORMANCE.md#where-we-differ-on-purpose), and then the Bootstrap-Finish gets 4.06 |
| 6.1.7.6-2 | 5.2.7.5 | But not the account of the bootstrap server and the Device object, which no Delete takes | Client | Yes | `deleting_everything_leaves_the_bootstrap_account_and_what_is_fixed`, `a_delete_of_one_thing_is_refused_when_it_cannot_be_done`, `no_delete_reaches_a_device_object_that_can_be_configured` |
| 6.1.7.6-3 | 5.2.7.5 | A Bootstrap-Delete with an instance has the object too | Bootstrap server | Yes | `what_cannot_be_asked_is_an_error`, `a_client_is_configured_in_order_and_each_step_waits_for_the_one_before` |

## 6.2 Client Registration Interface

| Rule | 1.0.2 | What it says | For | Have | Shown by |
|---|---|---|---|---|---|
| 6.2-1 | 5.3 | A server has Register, Update and De-register | Server | Yes | `a_client_stays_registered_until_it_deregisters`, `an_update_changes_what_it_has_and_no_more` |
| 6.2-2 | 5.3 | A client has Register and Update | Client | Yes | `it_registers_and_updates_at_the_location_it_is_given` |
| 6.2-3 | 5.3 | When the lifetime is over without an Update, the server removes the registration, and its observations | Server | Yes | `a_registration_ends_with_its_lifetime`, `an_observation_ends_with_the_registration`, `a_device_that_leaves_expires_or_is_removed_is_not_observed_again`. 1.0.2 says it of the registration only. `grace` gives a late Update more time, and is [off by default](../CONFORMANCE.md#protections-off-by-default) |
| 6.2-4 | – | An Update after that gets an error | Server | Yes | `an_update_after_the_end_is_too_late_even_before_the_timeout_is_handled` |
| 6.2-5 | 5.3 | The client then registers again before it does anything else. An Update is not enough | Client | Yes | `an_update_that_fails_registers_again`, `it_ends_with_the_registration` |
| 6.2-6 | 5.3 | A Lifetime that the server or the client writes is the new one of the registration | Client | Yes | `the_server_changes_the_lifetime`, `a_server_can_write_any_lifetime`. The application can have one refused that is shorter than it wants (`shortest_lifetime`) |
| 6.2-7 | 5.3, 5.3.1 | The lifetime in a Register or an Update is that of the Server object | Client | Yes | `a_register_has_the_lifetime_and_the_versions_of_the_objects`, `the_server_changes_the_lifetime` |
| 6.2-8 | 5.3 | A client should use the bindings that the Server object has | Client | Partly | `a_device_registers_over_udp_with_a_server_whose_binding_does_not_have_it`. There is only UDP |
| 6.2.1-1 | 5.3.1 | Once it is on and bootstrapped, a client registers with each server that it has a Server instance of | Client | Yes | `servers_register_in_their_order_and_those_without_one_at_once`, `a_device_from_the_factory_is_bootstrapped_and_registers_with_its_servers_in_order`. A `Client` by itself is for one server |
| 6.2.1-2 | 5.3.1 | The name in a Register is that of one client only on a server | Client | Does not apply | The application gives the name. A server takes a second client with it for the first one |
| 6.2.1-3 | 5.3.1 | The server uses the address that a Register came from for all that follows | Server | Yes | `a_registration_is_found_by_name_by_id_and_by_address`, `a_client_whose_address_changed_stays_registered_at_the_new_one` |
| 6.2.1-4 | 5.3.1 | A Register of a client that is registered replaces what there was | Server | Yes | `a_second_register_replaces_the_first_also_from_another_address` |
| 6.2.1-5 | 5.3.1 | A server has all the parameters of a Register, also the name, which a client may leave out | Server | Yes | `what_leshan_registers_with_is_read`, `a_register_is_written_as_each_version_has_it`, `a_client_registers_only_under_the_name_of_its_identity`. In 1.0.2 the client has to give it |
| 6.2.1-6 | 5.3.1 | A client has the version, the lifetime, and the objects and instances | Client | Yes | `a_register_is_written_as_each_version_has_it`, `a_register_has_the_lifetime_and_the_versions_of_the_objects`. In 1.0.2 the name too, and as 1.0 it does not register without (`only_lwm2m_1_0_requires_the_endpoint_name`) |
| 6.2.1-7 | 5.3.1 | The version is that of an approved specification | Client | Yes | `a_register_is_written_as_each_version_has_it` |
| 6.2.1-8 | – | The binding should be what the Device object has as its Supported Binding and Modes | Client | Yes | `the_device_object_shows_the_binding_of_the_client`, `it_registers_and_updates_at_the_location_it_is_given`, `a_binding_of_1_1_is_a_list_that_does_not_change_the_registration`. Both are what the application gives the client. 1.0.2 (5.3.1) has the Binding of the Server object there, and as 1.0 it is that (`a_client_registers_with_the_binding_of_the_server_object`) |
| 6.2.1-9 | 5.3.1 | Without a binding it is UDP | Server | Yes | `a_client_that_says_no_binding_has_udp` |
| 6.2.1-10 | 5.3.1 | A server refuses a client whose version it does not have | Server | Yes | `a_wrong_register_is_refused`, `a_wrong_parameter_is_an_error` |
| 6.2.1-11 | 5.3.1 | The list has the Server and the Device object | Client | Yes | `a_client_without_a_mandatory_object_is_an_error_that_names_it` |
| 6.2.1-12 | 5.3.1 | It does not have the Security object, nor the OSCORE object | Client | Yes | `security_objects_are_not_listed` |
| 6.2.1-13 | 5.3.1 | An object that the server does not know, or not in that version, is silently ignored, and the client registered | Server | Yes | `an_object_with_a_version_that_cannot_be_read_does_not_stop_a_register_or_an_update`, `what_leshan_sends_registers`. The application gets those that can be read |
| 6.2.1-14 | 5.3.1 | The list is in the CoRE Link Format, and says so | Client | Yes | `it_registers_and_updates_at_the_location_it_is_given`, `our_client_registers_with_leshan_over_ipv4` |
| 6.2.1-15 | 5.3.1 | Parameters of a link that LwM2M does not have are silently ignored | Server | Yes | `an_attribute_nobody_knows_may_hold_any_token` |
| 6.2.1-16 | – | A Register should have the name of the client | Client | Partly | `a_register_is_written_as_each_version_has_it`, `only_lwm2m_1_0_requires_the_endpoint_name`. The application can leave it out: see 7.3-1 |
| 6.2.1.1-1 | – | Servers with a Registration Priority Order are registered with in that order, from the lowest number | Client | Yes | `servers_register_in_their_order_and_those_without_one_at_once` |
| 6.2.1.1-2 | – | One without it does not wait for others, nor they for it | Client | Yes | `servers_register_in_their_order_and_those_without_one_at_once` |
| 6.2.1.1-3 | – | When one with Registration Failure Block fails, those after it wait, and it is tried again | Client | Yes | `a_server_that_blocks_holds_up_those_after_it_until_it_is_registered` |
| 6.2.1.1-4 | – | Without the block, the next one follows whether it was registered with or not | Client | Yes | `a_server_that_does_not_block_holds_up_the_next_for_one_sequence` |
| 6.2.1.1-5 | – | A sequence has as many attempts as the Communication Retry Count, and the Retry Timer doubles after each | Client | Yes | `the_retry_resources_say_when_a_server_has_failed`. An attempt can go out later than the timer says, for [RFC 7252](../CONFORMANCE.md#questions-of-reading). A pause is at least 1 second, also when the resource says 0 (`there_is_a_pause_between_attempts_when_every_resource_is_zero`) |
| 6.2.1.1-6 | – | The next sequence begins after the Sequence Delay Timer, and there are as many as the Sequence Retry Count | Client | Yes | `a_server_that_does_not_block_holds_up_the_next_for_one_sequence`, `a_failed_register_is_tried_again_ever_later_and_then_given_up`. A day after the last it [begins again](../CONFORMANCE.md#where-we-differ-on-purpose). But not when the timer says that there is no other: see E.2-21 of [appendix E](core-objects.md#e2-server). A pause is at least 1 second here too |
| 6.2.1.1-7 | – | The Initial Registration Delay Timer is over before the first attempt | Client | Yes | `servers_register_in_their_order_and_those_without_one_at_once`, `the_initial_delay_is_over_with_the_first_registration` |
| 6.2.1.1-8 | – | Bootstrap on Registration Failure says whether a failure leads to a bootstrap | Client | Yes | `a_failure_makes_the_device_bootstrap_unless_the_server_says_not_to`. How soon after the last bootstrap has [limits](../CONFORMANCE.md#where-we-differ-on-purpose) |
| 6.2.1.2-1 | 5.3.1.1 | Over the UDP binding a server sends its requests over UDP, and the client its answers | Both | Yes | `our_client_registers_with_leshan_over_ipv4`, `leshans_client_registers_with_us_over_ipv4` |
| 6.2.1.2-2 | 5.3.1.1 | The same for TCP, SMS and Non-IP | Both | Does not apply | We have UDP only |
| 6.2.1.2-3 | – | The Preferred Transport, and the binding in the argument of a Registration Update Trigger, are what the client uses, unless it does not have them | Client | Yes | `the_server_triggers_an_update`. There is UDP only. So another binding in the argument is one that it does not have, and the Update goes over UDP. There is no Preferred Transport, which is optional |
| 6.2.1.2-4 | – | A client takes it that a server has UDP, also when the Binding does not say so | Client | Yes | `a_device_registers_over_udp_with_a_server_whose_binding_does_not_have_it` |
| 6.2.1.2-5 | – | The PDN Type of an APN Connection Profile object is preferred | Client | Does not apply | We do not have that object |
| 6.2.1.2-6 | – | A new Binding changes neither the session there is nor the registration | Client | Yes | `a_binding_of_1_1_is_a_list_that_does_not_change_the_registration` |
| 6.2.2-1 | 5.3.2 | When a parameter of the registration changes, the client sends an Update | Client | Yes | `an_instance_is_created_and_the_server_told_of_it`, `a_change_is_sent_at_once_and_alone`, `the_server_changes_the_lifetime` |
| 6.2.2-2 | 5.3.2 | It has only what changed | Client | Yes | `an_update_has_only_what_changed`, `a_change_is_sent_at_once_and_alone` |
| 6.2.2-3 | 5.3.2 | A list of objects in it is the whole list | Client | Yes | `an_instance_is_created_and_the_server_told_of_it` |
| 6.2.2-4 | 5.3.2 | That does not have the Security object, nor the OSCORE object | Client | Yes | `security_objects_are_not_listed` |
| 6.2.2-5 | 5.3.2 | An object that the server does not know does not have the Update refused | Server | Yes | `an_object_with_a_version_that_cannot_be_read_does_not_stop_a_register_or_an_update` |
| 6.2.2-6 | 5.3.2 | The list is in the format of that in a Register | Client | Yes | `a_change_is_sent_at_once_and_alone` |
| 6.2.2-7 | 5.3, 5.3.2 | An Update without parameters is enough to renew the registration for another lifetime | Both | Yes | `it_registers_and_updates_at_the_location_it_is_given`, `a_registration_ends_when_its_lifetime_and_the_grace_pass` |
| 6.2.2-8 | – | Optional resources in it that the server does not support are ignored | Server | Yes | `what_is_not_text_is_an_error_only_in_a_known_parameter`. They are its parameters, as it has no other resources |
| 6.2.3-1 | 5.3.3 | With a De-register the server removes the registration | Server | Yes | `a_client_stays_registered_until_it_deregisters` |
| 6.2.3-2 | 5.3.3 | A client that is done with a server should send it a De-register | Client | Partly | `a_client_stays_registered_until_it_deregisters`, `a_bootstrap_leaves_registrations_alone_when_their_accounts_stay`. It does when a bootstrap takes the account of the server away. When the device is switched off or reset, the application has to ask for it |

## 6.3 Device Management and Service Enablement Interface

| Rule | 1.0.2 | What it says | For | Have | Shown by |
|---|---|---|---|---|---|
| 6.3-1 | 5.4 | Client and server have all operations of this interface that are not said to be optional | Both | Yes | `each_operation_is_sent_and_answered_as_the_specification_has_it`, `each_operation_on_an_instance_takes_its_right_and_no_other`, `a_discover_lists_what_there_is`, `an_instance_is_created_and_the_server_told_of_it` |
| 6.3-2 | 5.4 | A client ignores them until it is registered | Client | Yes | `a_request_of_the_server_is_ignored_until_the_client_is_registered`. 1.0.2 (5.4) also has them ignored while a bootstrap that the bootstrap server started goes on, and so they are (`other_servers_are_ignored_while_the_bootstrap_server_configures_the_device`) |
| 6.3-3 | 5.4 | Any of them on the Security object gets 4.01 | Client | Yes | `no_server_gets_to_the_security_and_oscore_objects`, `a_composite_read_is_unauthorized_when_all_of_it_is`. A Read-Composite with other paths too has the values of these, and not of this object |
| 6.3-4 | – | So does any on the OSCORE object | Client | Yes | `no_server_gets_to_the_security_and_oscore_objects`, `a_composite_read_is_unauthorized_when_all_of_it_is` |
| 6.3.1-1 | 5.4.1 | A Read without an instance is of all instances that the server may read | Client | Yes | `an_instance_and_an_object_are_read_without_what_cannot_be_read`, `a_read_of_an_object_leaves_out_what_the_server_may_not_read` |
| 6.3.1-2 | 5.4.1 | A Read without a resource is of the whole instance | Client | Yes | `an_instance_and_an_object_are_read_without_what_cannot_be_read` |
| 6.3.1-3 | – | A Read of a resource instance is an error when the resource can have only one | Client | Yes | `what_is_not_there_or_cannot_be_read_says_so` |
| 6.3.1-4 | – | Optional resources in the answer that the server does not know are silently ignored | Server | Yes | `the_types_of_values_come_from_the_model`. The application gets them with the others |
| 6.3.2-1 | 5.4.2 | A Discover of an object has its attributes, its instances and their resources | Client | Yes | `a_discover_lists_what_there_is`, `attributes_are_kept_where_they_are_written_and_discovered` |
| 6.3.2-2 | 5.4.2 | One of an instance has its attributes, and its resources with theirs | Client | Yes | `a_discover_lists_what_there_is`, `our_client_keeps_attributes_and_is_discovered_with_them` |
| 6.3.2-3 | 5.4.2 | One of a resource has its attributes, and those from its instance and object | Client | Yes | `attributes_are_kept_where_they_are_written_and_discovered` |
| 6.3.2-4 | – | It also has the instances of the resource, with the attributes that are set there | Client | Yes | `attributes_are_kept_where_they_are_written_and_discovered`. As 1.0 [without them](../CONFORMANCE.md#device-management) (`a_discover_of_1_0_has_no_resource_instances`) |
| 6.3.2-5 | 5.4.2 | Only the attributes of the server that asks are in the answer | Client | Yes | `each_server_has_attributes_of_its_own` |
| 6.3.2-6 | – | Optional resources in the answer that the server does not know are silently ignored | Server | Yes | `an_answer_of_leshan_reads_back_the_same`. The application gets them with the others |
| 6.3.3-1 | 5.4.3 | A Write of more than one value, or of instances of a resource, is in TLV or SenML | Server | Yes | `what_cannot_be_sent_is_refused_at_once`, `a_write_is_in_a_format_the_device_has` |
| 6.3.3-2 | 5.4.3 | A Write in a format that the client does not have is refused | Client | Yes | `a_write_that_is_wrong_changes_nothing` |
| 6.3.3-3 | – | So is one with a value of another type | Client | Yes | `a_write_that_is_wrong_changes_nothing`, `a_number_must_be_of_the_type_and_fit` |
| 6.3.3-4 | – | So is one with a value out of the range that the object has | Client | Yes | `a_value_out_of_the_range_of_its_resource_is_refused_before_the_object_sees_it`, `what_is_out_of_its_range_a_bootstrap_server_cannot_write`, `a_large_value_out_of_its_range_never_reaches_the_object`, `the_objects_are_those_of_the_tables`. The definition of a resource has the range, and the definitions of our objects have those of their tables. The object checks what is no range, such as the form of a text |
| 6.3.3-5 | – | So is one with an object link to what is not there | Client | Yes | `an_object_link_is_to_what_is_there_or_to_nothing` |
| 6.3.3-6 | 5.4.3 | So is one that would make or delete an instance of a resource that the client does not let it | Client | Yes | `a_write_to_a_resource_that_is_not_there_has_to_make_it`. The object decides |
| 6.3.3-7 | 5.4.3 | Replace: an instance or resource has the new values, and no others | Both | Yes | `an_instance_is_replaced_or_updated`, `instances_of_a_resource_are_written`, `a_replace_never_leaves_an_optional_resource_in_silence`, `each_operation_is_sent_and_answered_as_the_specification_has_it`. An object that cannot do it answers with an error |
| 6.3.3-8 | 5.4.3 | Partial update: what is not in the payload stays | Both | Yes | `an_instance_is_replaced_or_updated`, `instances_of_a_resource_are_written`, `each_operation_is_sent_and_answered_as_the_specification_has_it` |
| 6.3.3-9 | – | Nothing is deleted by it | Client | Yes | `instances_of_a_resource_are_written`. In 1.0.2 (5.4.3) it may delete instances of a resource |
| 6.3.3-10 | – | A Write of a resource instance is an error when the resource can have only one, or when that instance is not there | Client | Yes | `a_write_that_is_wrong_changes_nothing` |
| 6.3.3-11 | – | Optional resources that the client does not know are silently ignored | Client | Yes | `an_instance_is_replaced_or_updated` |
| 6.3.4-1 | 5.4.4 | One Write-Attributes can change several attributes | Both | Yes | `attributes_are_kept_where_they_are_written_and_discovered`, `each_operation_is_sent_and_answered_as_the_specification_has_it` |
| 6.3.4-2 | – | One for a resource instance is an error when the resource can have only one | Client | Yes | `attributes_are_kept_where_they_are_written_and_discovered` |
| 6.3.4-3 | 5.4.4 | An attribute without a value is unset at that level | Client | Yes | `attributes_are_kept_where_they_are_written_and_discovered`, `the_nearest_level_sets_an_attribute_and_the_server_object_the_rest` |
| 6.3.4-4 | 5.4.4 | It changes only the attributes for notifications | Client | Yes | `attributes_are_kept_where_they_are_written_and_discovered`, `a_malformed_query_is_refused`. One with another is refused |
| 6.3.5-1 | 5.4.5 | An Execute of an instance or of a resource instance is an error | Client | Yes | `an_execute_of_anything_but_a_resource_is_not_allowed` |
| 6.3.5-2 | 5.4.5 | Arguments in plain text have the syntax that is given | Both | Yes | `the_examples_of_the_specification_are_read`, `anything_but_arguments_is_refused`, `a_resource_is_executed_with_its_arguments` |
| 6.3.5-3 | – | Arguments are in plain text or SenML | Both | Yes | `the_arguments_of_an_execute_may_be_in_senml`, `each_operation_is_sent_and_answered_as_the_specification_has_it`. What they look like in SenML we had to [decide ourselves](../CONFORMANCE.md#where-we-differ-on-purpose) |
| 6.3.6-1 | 5.4.6 | A Create is of an object | Both | Yes | `an_instance_is_created_and_the_server_told_of_it`, `each_operation_is_sent_and_answered_as_the_specification_has_it` |
| 6.3.6-2 | 5.4.6 | When anything is wrong, nothing is made | Client | Partly | `a_create_that_is_wrong_creates_nothing`. An object of the application that refuses has to leave nothing behind itself |
| 6.3.6-3 | 5.4.6 | The object is one that the client has registered | Client | Yes | `a_create_that_is_wrong_creates_nothing` |
| 6.3.6-4 | 5.4.6 | The one instance of an object that can have only one has the ID 0 | Client | Yes | `a_create_that_is_wrong_creates_nothing` |
| 6.3.6-5 | 5.4.6 | The values are in TLV or SenML | Server | Yes | `what_cannot_be_sent_is_refused_at_once`, `each_operation_is_sent_and_answered_as_the_specification_has_it` |
| 6.3.6-6 | 5.4.6 | Optional resources that the client does not know are silently ignored | Client | Yes | `an_instance_is_created_and_the_server_told_of_it` |
| 6.3.6-7 | 5.4.6 | Optional ones that are not in the payload are not made | Client | Partly | `an_instance_is_created_and_the_server_told_of_it`. An object of the application has to see to it itself |
| 6.3.6-8 | 5.4.6 | When the payload has no ID, the client chooses one | Client | Yes | `an_instance_is_created_and_the_server_told_of_it`, `a_create_says_the_instance_or_leaves_it_to_the_client` |
| 6.3.6-9 | 5.4.6 | With several servers, the client makes the rights to the new instance: the server that created it owns it, and has all rights | Client | Partly | `a_server_owns_what_it_creates_until_it_is_deleted`. Not while there is no instance of the Access Control object, as 1.1 allows: each server has all rights then, and the first instance would [take them from the others](../CONFORMANCE.md#where-we-differ-on-purpose) (`a_device_without_rights_gives_each_server_all`) |
| 6.3.7-1 | 5.4.7 | A Delete is of an instance that the client has registered | Client | Yes | `an_instance_is_deleted_and_the_server_told_of_it` |
| 6.3.7-2 | 5.4.7 | None takes the Device object | Client | Yes | `an_instance_is_deleted_and_the_server_told_of_it`, `a_device_object_stays_even_when_the_application_would_delete_it` |
| 6.3.8-1 | – | A Read-Composite is done as far as it can be: what has no value is not in the answer | Client | Yes | `a_composite_read_leaves_out_what_there_is_no_value_of` |
| 6.3.8-2 | – | What to read is a list in SenML, with names and no values | Both | Yes | `the_paths_of_a_composite_request_have_no_values`, `values_of_several_objects_are_read_at_once`, `a_composite_request_that_is_not_one_is_refused` |
| 6.3.9-1 | – | A Write-Composite is done whole or refused | Client | Partly | `a_composite_write_that_cannot_be_done_whole_changes_nothing`, `a_write_composite_writes_all_or_nothing`. An object of the application that says it can, and then refuses, breaks this. The server gets 5.00 (`an_object_that_breaks_its_word_in_a_composite_write_is_an_error_of_the_client`) |
| 6.3.9-2 | – | Before that, the client sees to it that all is there and that the server may write it | Client | Yes | `a_composite_write_that_cannot_be_done_whole_changes_nothing`, `a_write_composite_writes_all_or_nothing` |
| 6.3.9-3 | – | What is not in the payload stays | Client | Yes | `a_composite_write_changes_what_it_has_and_nothing_else` |
| 6.3.9-4 | – | What to write is a list in SenML, with names and values | Both | Yes | `values_of_several_objects_are_written_at_once`, `a_composite_request_that_is_not_one_is_refused` |

## 6.4 Information Reporting Interface

| Rule | 1.0.2 | What it says | For | Have | Shown by |
|---|---|---|---|---|---|
| 6.4-1 | 5.5 | Client and server have all operations of this interface that are not said to be optional | Both | Yes | `every_kind_of_path_is_observed`, `a_device_is_observed_until_the_application_stops` |
| 6.4-2 | 5.5 | A client ignores them until it is registered | Client | Yes | `a_request_of_the_server_is_ignored_until_the_client_is_registered`. In 1.0.2 (5.5) also during such a bootstrap, as in 6.3-2 |
| 6.4-3 | 5.5 | An Observe of the Security object gets 4.01 | Client | Yes | `what_cannot_be_read_cannot_be_observed` |
| 6.4-4 | – | So does one of the OSCORE object | Client | Yes | `what_cannot_be_read_cannot_be_observed` |
| 6.4.1-1 | 5.5.1 | An Observe without an instance is of all, and one without a resource of the whole instance | Client | Yes | `every_kind_of_path_is_observed` |
| 6.4.1-2 | – | One of a resource instance is an error when the resource can have only one | Client | Yes | `what_cannot_be_read_cannot_be_observed` |
| 6.4.1-3 | 5.5.1 | A client that has forgotten what is observed registers again | Client | Yes | `a_new_registration_ends_the_observations`. It keeps them as long as the registration, and has neither after a restart |
| 6.4.1-4 | 5.5.1 | A server observes again whenever a client registers | Server | Yes | `an_observation_goes_on_with_the_next_registration_and_takes_nothing_of_the_last`. Not after a De-register or the end of the lifetime, as [we read the text](../CONFORMANCE.md#questions-of-reading). The application can turn it off (`restart_observations`) |
| 6.4.1-5 | 5.5.1 | A client should keep what is observed over a restart | Client | No | It registers anew after a restart, as it MUST (6.2.1), and a server then observes again, as it MUST (6.4.1-4). So nothing would be saved. See the [questions of reading](../CONFORMANCE.md#questions-of-reading) |
| 6.4.2-1 | 5.5.2 | A notification is sent once all its conditions are met | Client | Yes | `thresholds_and_steps_decide_what_is_a_change`, `a_change_waits_until_pmin_is_over_and_is_sent_then`, `pmax_notifies_without_a_change`. In 1.0.2 it only should be |
| 6.4.2-2 | 5.5.2 | It has the new value, and one of an object has all instances and resources | Client | Partly | `every_kind_of_path_is_observed`, `an_instance_is_notified_as_soon_as_one_of_its_resources_is_to_be`. A value that an object cannot say at that time is [left out](../CONFORMANCE.md#where-we-differ-on-purpose) |
| 6.4.2-3 | 5.5.2 | Without conditions, each change is notified | Client | Yes | `a_change_is_notified_with_the_token_and_the_next_number`. While a notification is not acknowledged the changes wait, and then only the newest value goes, as RFC 7641, 4.5.1 has it |
| 6.4.3-1 | 5.5.3 | A Cancel Observation ends the observation | Client | Yes | `a_get_with_the_token_cancels`, `a_reset_ends_an_observation` |
| 6.4.4-1 | – | When a condition of one path of an Observe-Composite is met, the notification has all of them | Client | Yes | `a_change_of_one_path_of_a_composite_notifies_all_of_them`, `each_path_of_a_composite_has_attributes_of_its_own` |
| 6.4.4-2 | – | What to observe is a list in SenML, as for a Read-Composite | Both | Yes | `the_paths_of_a_composite_request_have_no_values`, `several_paths_are_observed_with_one_request_until_the_application_stops`, `a_change_of_one_path_of_a_composite_notifies_all_of_them` |
| 6.4.4-3 | – | The server sees to it that the `pmin` of each resource in it is smaller than the `pmax` of all | Server | Partly | No test. The application sets the attributes, and says what to observe, so this is its own to do. Nothing compares them |
| 6.4.5-1 | – | A client with Observe-Composite has its cancellation | Client | Yes | `a_composite_observation_is_cancelled_with_its_token` |
| 6.4.6-1 | – | A Send has only values of instances that the client has registered | Client | Yes | `only_what_the_server_may_read_is_sent`, `a_new_instance_is_sent_once_the_server_knows_of_it` |
| 6.4.6-2 | – | And only of resources that can be read and that the server has the right to | Client | Yes | `only_what_the_server_may_read_is_sent`, `only_what_the_server_may_read_is_sent_to_it` |
| 6.4.6-3 | – | A server that finds a Send against the rules answers with an error | Server | Yes | `a_send_that_is_wrong_is_refused` |
| 6.4.6-4 | – | Optional resources in it that the server does not know are silently ignored | Server | Yes | `a_client_sends_values_of_what_it_registered`. The application gets them with the others |
| 6.4.6-5 | – | The values are in SenML JSON or SenML CBOR | Client | Yes | `only_what_the_server_may_read_is_sent`, `values_are_sent_and_the_server_takes_them` |

## 7.1 Resource Model

| Rule | 1.0.2 | What it says | For | Have | Shown by |
|---|---|---|---|---|---|
| 7.1-1 | 6.1 | An object is instantiated before its resources are used | Client | Yes | `what_is_not_there_or_cannot_be_read_says_so` |
| 7.1-2 | – | A client checks the type of a value that a server writes, and refuses a wrong one | Client | Yes | `a_write_that_is_wrong_changes_nothing`, `malformed_tlv_is_refused` |
| 7.1-3 | – | A server checks the type of a value that it reads | Server | Partly | `an_answer_that_cannot_be_read_says_why`, `a_send_that_is_wrong_is_refused`, `the_types_of_values_come_from_the_model`. For the objects 0 to 7, and for those that the application gives the types of. The values of others are what the format says of them |
| 7.1-4 | 6.1 | Each instance has the mandatory resources of its object | Client | Partly | `a_create_that_is_wrong_creates_nothing`, `the_device_object_has_what_it_is_given`. An object of the application has to see to it itself |
| 7.1-5 | 6.1 | An instance should have an instance of the Access Control object | Client | Partly | `a_device_without_rights_gives_each_server_all`. A device with one server has none, and needs none (8-2) |

## 7.2 Object Versioning

| Rule | 1.0.2 | What it says | For | Have | Shown by |
|---|---|---|---|---|---|
| 7.2.1-1 | 6.2.1 | A server can tell which version of an object a client has | Server | Yes | `what_leshan_registers_with_is_read`, `an_object_with_a_version_that_cannot_be_read_is_left_out_with_its_instances`. The application gets the version with the registration |
| 7.2.1-2 | 6.2.1, 6.2.2 | A new version of an object is registered with OMNA, under a URN with that version | All | Does not apply | It is about who defines an object |
| 7.2.3-1 | 6.2.3 | An object that LwM2M does not define has its version in the list, unless that is 1.0 | Client | Yes | `a_register_has_the_lifetime_and_the_versions_of_the_objects`, `a_discover_lists_what_there_is` |
| 7.2.3-2 | 6.2.3 | It is in the attribute `ver` of the object | Client | Yes | `a_register_has_the_lifetime_and_the_versions_of_the_objects`, `a_discover_lists_what_there_is` |

## 7.3 Identifiers

| Rule | 1.0.2 | What it says | For | Have | Shown by |
|---|---|---|---|---|---|
| 7.3-1 | – | The name is given when the security protocol does not have an identity for the server to go by | Client | Yes | `a_device_without_a_name_asks_only_a_bootstrap_server_over_dtls`, `a_device_without_a_name_registers_only_over_dtls`, `a_device_without_a_name_does_not_register_without_security`, `a_device_with_a_key_registers_without_a_name`, `a_wrong_register_is_refused`. Without security no server is asked without a name. An `Endpoint` and a `Bootstrap` go by the URI of the account, a client on Tokio by its connector, and one on Embassy by whether its `Remote` has a key. A bare `lwm2m_client::Client` has no security until it is told of it (`set_server_uri`, `set_secure`). Over DTLS the application decides whether to give it. Our server refuses a client that it has no name of. In 1.0.2 (5.3.1) it always is |
| 7.3-2 | 6.3 | 0 and 65535 are no Short Server ID of a server | Client | Yes | `a_configuration_that_is_not_consistent_can_be_corrected` |
| 7.3-3 | 6.3 | 65535 is not the ID of an object, an instance, a resource or a resource instance | Both | Yes | `a_path_with_the_reserved_id_is_not_valid`, `malformed_tlv_is_refused`, `the_reserved_id_is_not_written`. 1.0.2 says it only of the ID of an instance of an object |
| 7.3.1-1 | 5.3.1 | The name is unique at each server | Client | Does not apply | The application gives it |
| 7.3.1-2 | – | No decision is made on the name alone, before it is compared with the identity that the security protocol has | Server | Partly | `a_client_registers_only_under_the_name_of_its_identity`, `a_device_gets_only_the_configuration_of_its_identity`. Over DTLS. Without it there is no such identity, and the application says which names may come from which address (`a_client_registers_only_under_a_name_that_may_come_from_its_address`), or that any may. 1.0.2 (7.1.5) has the server compare the two |
| 7.3.1-3 | 6.3.1 | The name should be a URI or a URN | Client | Does not apply | The application gives it, and any text is taken |
| 7.3.1-4 | 6.3.1 | One of the URNs in the table has the format that is given there | Client | Does not apply | The same |
| 7.3.2-1 | 6.3.2 | What may be said about a resource that several objects use | All | Does not apply | It is about who defines an object |

## 7.4 Data Formats

| Rule | 1.0.2 | What it says | For | Have | Shown by |
|---|---|---|---|---|---|
| 7.4-1 | 6.4 | A server has all formats | Server | Yes | `leshan_takes_and_gives_a_value_of_each_type_in_each_format`, `leshan_takes_and_gives_the_json_of_1_0`, `single_values_are_what_leshan_sends` |
| 7.4-2 | – | A client has plain text, opaque and the CoRE Link Format | Client | Yes | `our_client_takes_and_gives_a_value_of_each_type_in_each_format`, `a_discover_lists_what_there_is`. In 1.0.2 (6.4) TLV is the only one that it has to have, and it has that |
| 7.4-3 | – | One of 1.1 should not use TLV, nor the JSON of 1.0 | Client | Partly | `a_read_that_names_no_format_gets_one_that_fits`, `a_format_that_does_not_fit_is_not_acceptable`. It does not have that JSON. It says that it has TLV, and answers in it when a server asks for that, and not of its own accord |
| 7.4-4 | 6.4 | A message with values says their format | Both | Yes | `a_resource_is_read_in_the_format_that_is_asked_for`, `each_operation_is_sent_and_answered_as_the_specification_has_it`, `a_send_that_is_wrong_is_refused` |
| 7.4-5 | 6.4 | A request for a format that the client does not have is refused | Client | Yes | `a_format_that_does_not_fit_is_not_acceptable` |
| 7.4-6 | 6.4 | Without one, the client chooses | Client | Yes | `a_read_that_names_no_format_gets_one_that_fits` |
| 7.4-7 | 6.4 | Each format has the number of the tables | Both | Yes | `a_resource_is_read_in_the_format_that_is_asked_for`, `leshan_takes_and_gives_a_value_of_each_type_in_each_format`, `our_client_takes_and_gives_a_value_of_each_type_in_each_format` |
| 7.4.1-1 | 6.4.1 | Plain text is for one value of a resource | Both | Yes | `a_format_that_does_not_fit_is_not_acceptable`, `a_write_that_is_wrong_changes_nothing`, `what_a_format_cannot_hold_is_not_written_and_the_error_says_where`. What it looks like is in C-1 |
| 7.4.2-1 | 6.4.2 | Opaque is for one value of a resource, and that is of bytes | Both | Yes | `a_format_that_does_not_fit_is_not_acceptable`, `what_a_format_cannot_hold_is_not_written_and_the_error_says_where` |
| 7.4.3-1 | – | CBOR is for one value of a resource, of any type, with a tag or without | Both | Yes | `a_format_that_does_not_fit_is_not_acceptable`, `what_a_format_cannot_hold_is_not_written_and_the_error_says_where`, `single_values_are_what_leshan_sends`, `malformed_cbor_is_refused` |
| 7.4.4-1 | 6.4.3 | In TLV, bits 2 to 0 of the type are ignored when there is a length field | Both | Yes | `the_low_bits_of_a_type_with_a_length_field_do_not_count` |
| 7.4.4-2 | 6.4.3 | The type, the ID, the length and the value are laid out as in the table | Both | Yes | `the_specifications_device_is_the_same_in_every_format`, `long_values_have_long_lengths`, `a_whole_object_has_its_instances` |
| 7.4.4-3 | 6.4.3 | When the request has no instance, each instance in the answer is an Object Instance TLV, however many there are | Client | Yes | `a_whole_object_has_its_instances`, `tlv_says_what_is_empty` |
| 7.4.4-4 | 6.4.3 | A resource that can have several instances is a Multiple Resource TLV, also with one or none | Both | Yes | `tlv_says_what_is_empty`, `the_specifications_device_is_the_same_in_every_format` |
| 7.4.5-1 | – | SenML JSON has the form that this section and RFC 8428 give it, with the object link | Both | Yes | `the_specifications_device_is_the_same_in_every_format`, `an_object_link_and_a_time_are_read_in_each_form_senml_has`, `malformed_senml_json_is_refused` |
| 7.4.5-2 | – | It has all fields of the table: base name, base time, name, time and the values | Both | Yes | `base_fields_hold_until_the_next`, `values_with_times_are_read_from_leshan`, `single_values_are_what_leshan_sends` |
| 7.4.5-3 | – | No object instance is in an answer more than once | Client | Yes | `a_composite_read_of_everything_has_each_value_once` |
| 7.4.5-4 | – | A server of 1.1 has the JSON of 1.0 too | Server | Yes | `a_device_of_1_0_may_answer_in_its_json`, `leshan_takes_and_gives_the_json_of_1_0` |
| 7.4.5-5 | – | A client of 1.1 does not use it | Client | Yes | `a_format_that_does_not_fit_is_not_acceptable`, `a_write_that_is_wrong_changes_nothing`. One that registers as 1.0 does |
| 7.4.5-6 | – | The time of a value is its own and the base time added, each 0 when it is not there. A negative one is relative to now | Both | Yes | `base_fields_hold_until_the_next`, `a_history_has_its_times`, `values_have_the_times_the_device_gives`. The application gets the time as the device gives it |
| 7.4.6-1 | – | SenML CBOR has the form of RFC 8428, with `vlo` for an object link | Both | Yes | `the_specifications_device_is_the_same_in_every_format`, `single_values_are_what_leshan_sends`, `malformed_senml_cbor_is_refused` |

## 8 Access Control

These rows are about a client with the feature `access-control` and its object. One without an object 2 has one server only (8-3), which has all rights.

| Rule | 1.0.2 | What it says | For | Have | Shown by |
|---|---|---|---|---|---|
| 8-1 | – | With several servers there are instances of the Access Control object, unless each server has all rights | Client | Yes | `a_device_without_rights_gives_each_server_all`. As 1.0 a client has to have them (`a_device_of_1_0_with_several_servers_and_no_rights_is_not_consistent`) |
| 8-2 | – | A client with one server need not have such an instance, and that server has all rights then | Client | Yes | `a_device_without_rights_gives_each_server_all`. As 1.0 it has them also when there are instances: see 7.3-1 of [LwM2M 1.0.2](lwm2m-1.0.2.md#73-access-control) |
| 8-3 | – | A client that cannot have such instances has one server only | Client | Yes | `a_device_that_can_give_no_rights_has_one_server`, `a_device_with_several_servers_and_no_access_control_object_is_told_so`, `a_device_with_several_servers_and_no_access_control_object_does_not_start`, `a_device_of_1_0_with_several_servers_and_no_rights_is_not_consistent`. That is one without an object 2, whatever the features of the crate are: it does not start with several, and refuses a bootstrap that gives it several |
| 8.1.2.1-1 | 7.3.1.2.1 | A server creates instances of an object only with a right of its own, in the instance for that object | Client | Yes | `only_a_right_of_its_own_lets_a_server_create`, `the_only_server_in_1_0_creates_and_changes_rights_only_as_the_instances_say` |
| 8.1.2.1-2 | 7.3.1.2.1 | Such an instance is made and changed in a bootstrap only | Client | Yes | `only_a_bootstrap_server_says_who_may_create`, `a_bootstrap_server_writes_and_reads_access_rights`, `the_only_server_in_1_0_creates_and_changes_rights_only_as_the_instances_say` |
| 8.1.2.1-3 | 7.3.1.2.1 | That instance has 65535 as the ID of the instance that it is about, and as its owner | Client | Yes | `only_a_right_of_its_own_lets_a_server_create`, `only_a_bootstrap_server_says_who_may_create` |
| 8.1.2.2-1 | 7.3.1.2.2 | What servers may do with an instance is in an instance of the Access Control object for it | Client | Yes | `rights_are_those_of_the_server_then_those_of_the_owner_then_the_default` |
| 8.1.2.2-2 | 7.3.1.2.2 | One is made when a server creates an instance, with that server as the owner | Client | Partly | `a_server_owns_what_it_creates_until_it_is_deleted`. Not while there is none, as 1.1 allows: see 6.3.6-9 |
| 8.1.2.2-3 | 7.3.1.2.2 | Those that are made in a bootstrap fit the configuration | Client | Yes | `rights_that_contradict_each_other_are_not_consistent`, `a_configuration_that_is_not_consistent_can_be_corrected` |
| 8.1.2.2-4 | 7.3.1.2.2 | Outside of a bootstrap only the owner changes one | Client | Yes | `an_owner_manages_the_rights_to_what_it_owns`, `the_only_server_in_1_0_creates_and_changes_rights_only_as_the_instances_say` |
| 8.1.2.2-5 | 7.3.1.2.2 | The owner can add rights of a server that has none yet | Client | Yes | `a_server_owns_what_it_creates_until_it_is_deleted` |
| 8.1.2.2-6 | 7.3.1.2.2 | The rights of servers without their own have the ID 0 | Client | Yes | `rights_are_those_of_the_server_then_those_of_the_owner_then_the_default` |
| 8.1.2.2-7 | 7.3.1.2.2 | When the owner deletes an instance, the rights to it go too | Client | Yes | `a_server_owns_what_it_creates_until_it_is_deleted`, `the_last_rights_go_too_with_what_they_are_about` |
| 8.1.3-1 | 7.3.1.3 | A device without instances of this object that gets another server gets them in that bootstrap | Client | Partly | `a_device_of_1_0_with_several_servers_and_no_rights_is_not_consistent`. As 1.0. In 1.1 a bootstrap without them is taken, and each server has all rights, which 8-1 allows |
| 8.2-1 | 7.3.2 | The client gets the rights of the server, sees whether they are enough, and then whether the resource has the operation | Client | Yes | `each_operation_on_an_instance_takes_its_right_and_no_other`, `an_execute_of_an_instance_is_refused_for_the_right_before_it_is_for_the_target` |
| 8.2-2 | 7.3.2 | Read, Observe and Write-Attributes take R, a Write W, a Delete D, an Execute E, and a Discover none | Client | Yes | `each_operation_on_an_instance_takes_its_right_and_no_other`, `a_server_without_the_right_learns_whether_there_is_an_instance_and_no_more` |
| 8.2-3 | 7.3.2 | What can be done with a resource can be done with each of its instances | Client | Yes | `instances_of_a_resource_are_written`, `what_is_not_there_or_cannot_be_read_says_so` |
| 8.2.1-1 | 7.3.2.1 | For a Create only the server's own entry for the object counts, and it has to have the right to create | Client | Yes | `only_a_right_of_its_own_lets_a_server_create`, `the_only_server_in_1_0_creates_and_changes_rights_only_as_the_instances_say` |
| 8.2.1-2 | 7.3.2.1 | An owner without an entry has all rights | Client | Yes | `rights_are_those_of_the_server_then_those_of_the_owner_then_the_default` |
| 8.2.1-3 | 7.3.2.1 | A server with an entry has what that says | Client | Yes | `rights_are_those_of_the_server_then_those_of_the_owner_then_the_default` |
| 8.2.1-4 | 7.3.2.1 | Any other has what the entry with the ID 0 says | Client | Yes | `rights_are_those_of_the_server_then_those_of_the_owner_then_the_default` |
| 8.2.1-5 | 7.3.2.1 | Without that it has none | Client | Yes | `rights_are_those_of_the_server_then_those_of_the_owner_then_the_default` |
| 8.2.1-6 | – | A Write-Composite takes the right to write to each instance that is in it | Client | Yes | `a_write_composite_writes_all_or_nothing` |
| 8.2.1-7 | – | A Read-Composite or Observe-Composite leaves out the instances that the server may not read | Client | Yes | `a_read_composite_leaves_out_what_the_server_may_not_read_unless_that_is_all`, `a_composite_observation_leaves_out_what_the_server_may_not_read_until_that_is_all` |
| 8.2.1-8 | – | When it may read none of them, it has no right | Client | Yes | `a_read_composite_leaves_out_what_the_server_may_not_read_unless_that_is_all`, `a_composite_read_is_unauthorized_when_all_of_it_is` |
| 8.2.2-1 | 7.3.2.2, 7.3.2.3 | Without the right, the answer is 4.01 and nothing is done | Client | Yes | `each_operation_on_an_instance_takes_its_right_and_no_other` |
| 8.2.2-2 | 7.3.2.2, 7.3.2.3 | A Write with a resource that cannot be written gets 4.05, and nothing is written | Client | Yes | `a_write_that_is_wrong_changes_nothing`, `a_composite_write_that_cannot_be_done_whole_changes_nothing` |
| 8.2.2-3 | 7.3.2.3 | A Read or an Observe has all resources but those that cannot be read | Client | Yes | `an_instance_and_an_object_are_read_without_what_cannot_be_read`, `an_instance_is_not_observed_when_one_of_its_values_cannot_be_read`. One that an object cannot say at that time has the request refused |
| 8.2.2-4 | – | So has a Read-Composite, of the instances that the server may read | Client | Yes | `a_composite_read_has_the_values_of_all_its_paths`, `a_composite_read_leaves_out_what_there_is_no_value_of` |
| 8.2.2-5 | 7.3.2.3 | An Execute without a resource is not done, and gets 4.05 | Client | Yes | `an_execute_of_anything_but_a_resource_is_not_allowed` |
| 8.2.2-6 | 7.3.2.2 | An Execute of a resource with the right to it is done | Client | Yes | `a_resource_is_executed_with_its_arguments` |
| 8.2.2-7 | 7.3.2.3 | So are a Delete, a Write-Attributes and a Discover | Client | Partly | `each_operation_on_an_instance_takes_its_right_and_no_other`, `a_server_without_the_right_learns_whether_there_is_an_instance_and_no_more`. An object can refuse a Delete with 4.05, and those of ours do that have to stay, such as the Server object |
| 8.2.3-1 | 7.3.2.4 | A Write, an Execute or a Delete of an object is not done, and gets 4.05 | Client | Yes | `a_write_that_is_wrong_changes_nothing`, `an_execute_of_anything_but_a_resource_is_not_allowed`, `an_instance_is_deleted_and_the_server_told_of_it` |
| 8.2.3-2 | 7.3.2.4 | A Create takes the right to it | Client | Yes | `only_a_right_of_its_own_lets_a_server_create` |
| 8.2.3-3 | 7.3.2.4 | One without all mandatory resources gets 4.00, and nothing is made | Client | Yes | `a_create_that_is_wrong_creates_nothing`. Those that a server cannot write need not be there |
| 8.2.3-4 | 7.3.2.4 | The client gives the resources that can only be read their values, and ignores those in the payload | Client | Yes | `an_instance_is_created_and_the_server_told_of_it`, `a_create_ignores_what_it_has_for_read_only_resources_whatever_it_is`. The object gives them |
| 8.2.3-5 | 7.3.2.4 | One with the ID of an instance that is there gets 4.00, and nothing is made | Client | Yes | `a_create_that_is_wrong_creates_nothing` |
| 8.2.3-6 | 7.3.2.4 | A Discover of an object takes no right | Client | Yes | `a_server_without_the_right_learns_whether_there_is_an_instance_and_no_more` |
| 8.2.3-7 | 7.3.2.4 | A Read or an Observe of an object has the instances that the server may read, together | Client | Yes | `a_read_of_an_object_leaves_out_what_the_server_may_not_read` |
| 8.2.3-8 | 7.3.2.4 | A Write-Attributes of an object is done | Client | Yes | `a_read_of_an_object_leaves_out_what_the_server_may_not_read` |
| 8.2.4-1 | 7.3.2.5 | Before each notification the client sees whether the server may still read it, and does not send it if not | Client | Yes | `a_server_is_not_notified_of_what_it_may_not_read_any_more`, `a_value_that_waits_for_its_turn_is_not_sent_once_the_right_to_it_is_gone`, `a_first_answer_that_waits_has_nothing_that_the_server_lost_the_right_to` |

## Appendix C Data Types

| Rule | 1.0.2 | What it says | For | Have | Shown by |
|---|---|---|---|---|---|
| C-1 | C | A value of each type looks in each format as the table has it | Both | Yes | `single_values_are_what_leshan_sends`, `leshans_answer_with_every_type_is_the_same_in_every_format`. But for the next row |
| C-2 | – | A time in SenML CBOR is a date and a time as a string | Both | Partly | `an_object_link_and_a_time_are_read_in_each_form_senml_has`, `dates_are_read_as_seconds_since_the_epoch`. We read it, and write a number, as [the example in 7.4.6](../CONFORMANCE.md#where-we-differ-on-purpose) does |
| C-3 | C | A boolean in TLV is one byte, 0 or 1 | Both | Yes | `malformed_tlv_is_refused`, `single_values_are_what_leshan_sends` |
| C-4 | C | An integer in TLV has 1, 2, 4 or 8 bytes, and a float 4 or 8 | Both | Yes | `integers_keep_every_digit_and_take_the_fewest_bytes`, `floats_are_read_as_they_were_written`, `malformed_tlv_is_refused` |
| C-5 | C | An object link to nothing is twice 65535 | Both | Yes | `an_object_link_is_to_what_is_there_or_to_nothing`, `object_links_are_read_from_the_specifications_examples` |
| C-6 | – | A Corelnk to an instance is checked as an object link is | Client | Yes | `a_corelnk_to_an_instance_is_to_one_that_is_there`. When it is plainly the path of an instance, and not with a host, a query or percent-encoding |
| C-7 | C | The range of a number should be defined | All | Does not apply | It is about who defines an object |

## Appendix D Object Template

| Rule | 1.0.2 | What it says | For | Have | Shown by |
|---|---|---|---|---|---|
| D-1 | D | What the definition of an object has: its version, its URN, its XML file, and an Execute without a type and with one instance | All | Does not apply | It is about who defines an object |
| D-2 | D | An object that is mandatory and can have only one instance has one | Client | Yes | `lwm2m-client::a_device_without_a_mandatory_object_does_not_start`, `no_delete_reaches_a_device_object_that_can_be_configured` |
| D-3 | D | A client has the mandatory objects | Client | Yes | `a_client_without_a_mandatory_object_is_an_error_that_names_it` |
| D-4 | D | It should have the optional ones | Client | Partly | `our_client_registers_with_leshan_over_ipv4`. Of those in appendix E all but OSCORE, two of them behind [features](../CONFORMANCE.md#which-build-this-is-about) |
| D-5 | D | A mandatory resource is in each instance, and once when it can have only one | Client | Partly | `the_device_object_has_what_it_is_given`, `a_write_that_is_wrong_changes_nothing`. An object of the application has to see to it itself |

## Appendices G and H Smartcard

| Rule | 1.0.2 | What it says | For | Have | Shown by |
|---|---|---|---|---|---|
| G-1 | G | How bootstrap information is stored on a smartcard and read from it | Client | Does not apply | No smartcard, which is optional |
| H-1 | H | How a secure channel to it is made | Client | Does not apply | The same |
