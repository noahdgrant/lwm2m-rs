# Core 1.1.1, appendix E

LwM2M 1.1.1, Core Specification, appendix E: the objects that it defines, and what their resources are for. The rest is on the [page of Core](core.md). [CONFORMANCE.md](../CONFORMANCE.md#rules-of-the-text) says how to read this, and has the totals. `scripts/conformance.sh "Core 1.1.1, appendix E"` runs the tests.

The rules are in our own words. "1.0.2" is the section of LwM2M 1.0.2 with the same rule, or with one that differs only in what 1.1 added, and "–" is for a rule that is new in 1.1, or that 1.0.2 has in another way. What it says less of is in the last column. Each object has a table of its resources. The first row about it is for that table: which resources there are, with their operations, their types, which are mandatory, and which can have several instances.

The objects are those of `lwm2m-client`, and hold what the application knows of the device. So a rule about the value of a resource is "partly" where only the application can follow it. An optional resource that is not there is no gap.

## E Objects

| Rule | 1.0.2 | What it says | For | Have | Shown by |
|---|---|---|---|---|---|
| E-1 | E | A server has the Security, Server and Device objects | Server | Yes | `the_account_of_a_server_is_written_whole_in_the_format_the_client_prefers`, `the_types_of_values_come_from_the_model`, `each_operation_is_sent_and_answered_as_the_specification_has_it`. The bootstrap server writes the first |
| E-2 | – | Each object has the version in the table | Client | Yes | `the_objects_are_those_of_the_tables`. In 1.0.2 each is 1.0 |

## E.1 Security

| Rule | 1.0.2 | What it says | For | Have | Shown by |
|---|---|---|---|---|---|
| E.1-1 | E.1 | The object is as in its table | Client | Yes | `the_objects_are_those_of_the_tables`. The resources for SMS are optional, and not there: 6 to 9 |
| E.1-2 | E.1 | One instance should be for a bootstrap server | Client | Does not apply | The application says which accounts a device begins with |
| E.1-3 | E.1 | Only a bootstrap server changes the resources, or a smartcard, and no other server gets to them | Client | Yes | `no_server_gets_to_the_security_and_oscore_objects`, `a_bootstrap_server_writes_what_the_others_can_only_read` |
| E.1-4 | E.1 | The LwM2M Server URI (0) is a URI of CoAP, with up to 255 bytes | Client | Yes | `the_security_object_takes_what_is_in_the_ranges_of_its_table`, `an_account_is_supported_when_its_uri_and_credentials_go_together`, `an_account_with_a_key_is_supported_when_its_uri_is_secure`, `a_uri_says_where_a_server_is_and_what_its_requests_say` |
| E.1-5 | E.1 | Bootstrap-Server (1) says whether the instance is for a bootstrap server | Client | Yes | `a_device_from_the_factory_gets_a_server_to_register_with`, `a_new_bootstrap_account_takes_the_place_of_the_one_there_is` |
| E.1-6 | E.1 | Security Mode (2) is from 0 to 4, and says what the keys are | Client | Partly | `the_security_object_takes_what_is_in_the_ranges_of_its_table`, `credentials_are_what_their_resources_say`, `an_account_with_a_key_is_supported_when_its_uri_is_secure`, `an_account_with_raw_public_keys_is_supported_when_its_uri_is_secure`, `an_account_with_certificates_is_supported_when_its_uri_is_secure`. It takes 0 to 3, and not a certificate with EST (4). `lwm2m-embassy` has raw public keys (1) with the feature `raw-public-keys` (`a_server_is_reached_with_raw_public_keys_if_the_account_has_all_of_them`, `an_endpoint_registers_with_the_raw_public_keys_that_a_bootstrap_gives_it`). It has no certificates (2), and refuses an account with them |
| E.1-7 | E.1, E.1.1 | The keys are in 3 to 5, in the form that the mode says | Client | Yes | `credentials_are_what_their_resources_say`, `no_one_gets_the_secret_key_from_the_security_object` |
| E.1-8 | E.1 | An instance that is not for a bootstrap server has a Short Server ID (10) | Client | Yes | `the_security_object_takes_what_is_in_the_ranges_of_its_table` |
| E.1-9 | E.1 | That is not 0 or 65535, and of one server only | Client | Yes | `a_configuration_that_is_not_consistent_can_be_corrected`, `the_security_object_takes_what_is_in_the_ranges_of_its_table`. It is checked at the Bootstrap-Finish, as some send another for a bootstrap server, where it means nothing |
| E.1-10 | E.1 | A client that asks for a bootstrap has the Client Hold Off Time (11), and waits for that long before it does | Client | Yes | `a_bootstrap_waits_for_the_hold_off_time` |
| E.1-11 | E.1 | The account of the bootstrap server goes after the Bootstrap-Server Account Timeout (12) | Client | Yes | `the_account_of_the_bootstrap_server_goes_when_its_time_is_over`. See 6.1.3.3-6 of [Core](core.md) |
| E.1-12 | E.1 | Without that, or with 0, it stays | Client | Yes | `an_account_without_a_timeout_stays` |
| E.1-13 | – | The OSCORE Security Mode (17) is a link to the instance of the OSCORE object | Client | Partly | `a_server_that_is_to_be_reached_over_oscore_is_not_reached_without`. There is no OSCORE, so an account with a link is refused in the Bootstrap-Finish. |
| E.1-14 | E.1 | What the resources for SMS are (6 to 9) | Client | Does not apply | No SMS. That a message from an unknown number is ignored is in 1.0.2 here, and in 1.1 in Transport |
| E.1-15 | – | What the resources for certificates and cipher suites are (13 to 16), and what holds without them | Client | Yes | `each_certificate_usage_is_what_the_specification_says`, `an_account_says_how_the_certificate_of_its_server_is_checked`, `an_account_with_raw_public_keys_can_have_the_hash_of_its_servers`, `a_device_asks_for_the_name_of_its_account_with_each_kind_of_credentials`, `an_account_can_have_only_some_cipher_suites`, and on Embassy, where 14 and 16 mean something, and 13 and 15 only say which raw public keys are refused, `the_server_is_asked_for_the_name_that_goes_with_the_key` and `a_server_is_not_reached_with_another_cipher_suite_than_its_account_has` |

## E.2 Server

| Rule | 1.0.2 | What it says | For | Have | Shown by |
|---|---|---|---|---|---|
| E.2-1 | E.2 | The object is as in its table | Client | Yes | `the_objects_are_those_of_the_tables`. These are optional, and not there: 10, 12, 21 and 22 |
| E.2-2 | E.2 | A bootstrap server has no instance | Client | Yes | `a_configuration_that_is_not_consistent_can_be_corrected`. An instance without the account of a server that is not one is refused |
| E.2-3 | E.2 | The Short Server ID (0) is from 1 to 65534, and links the instance to that of the Security object | Client | Yes | `a_configuration_that_is_not_consistent_can_be_corrected`. In 1.0.2 it can be 65535 here, and not in E.1 |
| E.2-4 | E.2 | The Lifetime (1) is that of the registration | Client | Yes | `the_server_changes_the_lifetime`, `a_register_has_the_lifetime_and_the_versions_of_the_objects` |
| E.2-5 | E.2 | Without the Default Minimum Period (2) it is 0 | Client | Yes | `a_change_is_notified_with_the_token_and_the_next_number`. With one, and with a Default Maximum Period (3): 5.1.2-17 and 5.1.2-19 of [Core](core.md) |
| E.2-6 | E.2 | A client that gets a Disable (4) answers, deregisters, and ends the connection | Client | Yes | `a_server_that_disables_itself_is_left_alone_for_that_long`, `a_server_that_disables_itself_is_left_without_a_connection`, `what_a_server_does_to_the_account_of_another_the_other_client_does` |
| E.2-7 | E.2 | From then on it sends the server nothing, and ignores what comes from it | Client | Yes | `a_server_that_disables_itself_is_left_alone_for_that_long` |
| E.2-8 | E.2 | After the Disable Timeout (5) it registers again | Client | Yes | `a_server_that_disables_itself_is_left_alone_for_that_long`. An [option](../CONFORMANCE.md#protections-off-by-default) of the application can make that later |
| E.2-9 | E.2 | Without that resource it is a day | Client | Yes | `a_disabled_server_gets_what_was_stored_once_it_observes_again` |
| E.2-10 | E.2 | With Notification Storing (6), notifications are stored while the server is disabled or the client offline, and reported after that | Client | Partly | `a_disabled_server_gets_what_was_stored_once_it_observes_again`, `what_is_due_while_the_server_does_not_acknowledge_is_stored`, `what_is_stored_is_for_the_next_registration_too`, `nothing_is_stored_when_the_server_does_not_want_it_or_the_format_has_no_times`. Only for a server that observes in SenML. The other formats have no times, and an old value would look like the present one. So the server gets the newest only, [on purpose](../CONFORMANCE.md#where-we-differ-on-purpose) |
| E.2-11 | E.2 | Without it they are not, and what is stored is dropped | Client | Yes | `nothing_is_stored_when_the_server_does_not_want_it_or_the_format_has_no_times`, `what_is_stored_is_dropped_when_the_server_turns_that_off` |
| E.2-12 | E.2 | A client uses the transport in the Binding (7), if it has it | Client | Yes | `a_binding_of_1_1_is_a_list_that_does_not_change_the_registration`, `a_device_registers_over_udp_with_a_server_whose_binding_does_not_have_it`. It has UDP only |
| E.2-13 | E.2 | It sends an Update when the Registration Update Trigger (8) is executed | Client | Yes | `the_server_triggers_an_update`, `each_trigger_has_its_update`. An [option](../CONFORMANCE.md#protections-off-by-default) of the application can limit that |
| E.2-14 | – | It asks for a bootstrap when the Bootstrap-Request Trigger (9) is executed | Client | Yes | `a_server_can_have_the_device_bootstrap`. The resource is optional, and there only when the application sets `can_bootstrap` |
| E.2-15 | – | The TLS-DTLS Alert Code (11) has the most recent alert that came from the server | Client | Yes | `the_server_object_has_the_last_alert_and_other_servers_are_told`, `lwm2m-tokio::the_server_object_has_a_warning_of_a_session_that_goes_on`, `lwm2m-embassy::the_server_object_has_a_warning_of_a_session_that_goes_on`. Also one that ends nothing, such as a warning. While a handshake goes on it still has the one from before, and the last that came [once that is over](../CONFORMANCE.md#where-we-differ-on-purpose) |
| E.2-16 | – | Only a bootstrap server gets to the resources that say how to register (13 to 20) | Client | Yes | `no_server_gets_to_what_says_how_to_register` |
| E.2-17 | – | The servers are registered with in the order, after the delay and with the block that 13 to 15 say | Client | Yes | `servers_register_in_their_order_and_those_without_one_at_once`, `the_initial_delay_is_over_with_the_first_registration`, `a_server_that_blocks_holds_up_those_after_it_until_it_is_registered`, `a_server_that_does_not_block_holds_up_the_next_for_one_sequence` |
| E.2-18 | – | The delay (14) counts only until the first registration after a bootstrap | Client | Yes | `the_initial_delay_is_over_with_the_first_registration`, `the_initial_delay_does_not_count_when_the_application_starts_it_again`, `the_initial_delay_counts_again_after_a_bootstrap_that_succeeds`. Over a restart the application has to keep which servers it was registered with, and say so with `keep_registered` (`the_initial_delay_counts_after_a_restart_only_for_servers_not_registered_with_since_the_bootstrap`). If it does not, the accounts count as from the factory, which is a bootstrap too (Core 6.1.3.1), and the delay counts at each start |
| E.2-19 | – | With Bootstrap on Registration Failure (16) the client should bootstrap when a registration fails, and without it go on trying | Client | Yes | `a_failure_makes_the_device_bootstrap_unless_the_server_says_not_to`, `a_refusal_makes_the_device_bootstrap_at_once_and_the_attempts_go_on`. When all servers have failed it bootstraps also with false, as 6.1.4-4 of [Core](core.md#61-bootstrap-interface) has it |
| E.2-20 | – | A registration is tried as often, and with the times between, as 17 to 20 say | Client | Yes | `the_retry_resources_say_when_a_server_has_failed`, `a_server_that_does_not_block_holds_up_the_next_for_one_sequence`. A day after the last attempt it [begins again](../CONFORMANCE.md#where-we-differ-on-purpose), unless the application turns that off. See 6.2.1.1-5 and 6.2.1.1-6 of [Core](core.md) |
| E.2-21 | – | With the highest number in the Communication Sequence Delay Timer (19) there is no other sequence | Client | Yes | `the_retry_resources_say_when_a_server_has_failed`, `a_server_that_has_failed_is_tried_again_only_as_the_last_resort`. It goes before `last_resort`. A bootstrap that writes the account begins again |
| E.2-22 | – | A client sends with Send only when Mute Send (23) is there and false | Client | Yes | `the_server_turns_it_on_and_off` |
| E.2-23 | E.2 | The default of Notification Storing (6) is true | Client | Yes | `a_disabled_server_gets_what_was_stored_once_it_observes_again` |
| E.2-24 | – | What the APN Link (10), Last Bootstrapped (12), the Trigger for SMS (21) and the Preferred Transport (22) are, and that the last names one transport only | Client | Does not apply | They are optional, and not there |

## E.3 Access Control

| Rule | 1.0.2 | What it says | For | Have | Shown by |
|---|---|---|---|---|---|
| E.3-1 | E.3 | The object is as in its table | Client | Yes | `the_objects_are_those_of_the_tables`. With the feature `access-control` |
| E.3-2 | E.3 | The Object ID (0) and the Object Instance ID (1) say which instance the rights are about | Client | Yes | `rights_are_those_of_the_server_then_those_of_the_owner_then_the_default`, `rights_that_contradict_each_other_are_not_consistent`, `a_bootstrap_server_writes_and_reads_access_rights` |
| E.3-3 | E.3 | The ID of an instance of the ACL (2) is the Short Server ID of the server that has these rights | Client | Yes | `rights_are_those_of_the_server_then_those_of_the_owner_then_the_default`, `rights_that_cannot_be_are_refused` |
| E.3-4 | E.3 | The one with the ID 0 has the rights by default | Client | Yes | `rights_are_those_of_the_server_then_those_of_the_owner_then_the_default` |
| E.3-5 | E.3 | Each right has its bit, and the others are for later | Client | Yes | `each_right_has_its_bit`, `each_operation_on_an_instance_takes_its_right_and_no_other` |
| E.3-6 | E.3 | Only the owner (3) manages the instance | Client | Yes | `an_owner_manages_the_rights_to_what_it_owns` |
| E.3-7 | E.3 | With 65535 as the owner it is made and changed in a bootstrap only | Client | Yes | `no_server_changes_the_rights_that_nobody_owns`, `a_bootstrap_server_writes_and_reads_access_rights` |

## E.4 Device

| Rule | 1.0.2 | What it says | For | Have | Shown by |
|---|---|---|---|---|---|
| E.4-1 | E.4 | The object is as in its table | Client | Yes | `the_objects_are_those_of_the_tables`. ExtDevInfo (22) is optional, and not there. The Current Time (13) can be written only as in E.4-10 |
| E.4-2 | E.4 | The device reboots when Reboot (4) is executed | Client | Partly | `the_device_object_has_what_it_is_given`. The application is told, and does it |
| E.4-3 | E.4 | It goes back to how it left the factory when Factory Reset (5) is executed, and can bootstrap after that | Client | Partly | `a_server_can_have_the_device_go_back_to_how_it_left_the_factory`. The application does it. The resource is optional, and there only when the application sets `can_factory_reset`. |
| E.4-4 | E.4 | A power source has the same instance ID in 6, 7 and 8 | Client | Yes | `a_voltage_and_a_current_are_of_a_power_source_with_the_same_instance`. The application gives the IDs. A voltage or a current with one that no power source has is not there |
| E.4-5 | E.4 | The kind of a power source, the Battery Level (9), an Error Code (11) and the Battery Status (20) are in their ranges | Client | Yes | `what_is_out_of_its_range_a_bootstrap_server_cannot_write`, `our_objects_say_nothing_that_is_out_of_the_ranges_of_their_tables`. When the application sets one that is not, a server that reads it gets 5.00 |
| E.4-6 | E.4 | Without an error there is one instance of the Error Code, with 0 | Client | Yes | `the_device_object_has_what_it_is_given` |
| E.4-7 | E.4 | Each further error gets an instance, and it is that instance that goes when the error does | Client | Yes | `an_error_of_the_device_keeps_its_instance_until_it_is_gone`. The application gives each error its ID |
| E.4-8 | E.4 | Reset Error Code (12) leaves only one 0, and the device looks again at what is wrong | Client | Partly | `the_device_object_has_what_it_is_given`. The object clears the errors, and the application has to look again |
| E.4-9 | E.4 | The Current Time (13) should go on by itself | Client | Partly | `the_device_object_has_what_it_is_given`. It is read from the clock of the application each time |
| E.4-10 | E.4 | A server can write it | Client | Partly | `a_server_sets_the_clock_when_the_application_takes_the_time`. Only when the application sets `set_clock`. Without that the server gets 4.05 |
| E.4-11 | E.4 | The Supported Binding and Modes (16) are those that the client has | Client | Yes | `the_device_object_shows_the_binding_of_the_client`, `a_bootstrap_server_cannot_give_the_device_another_binding`. The client tells the object. A bootstrap server that writes another is told that the configuration is not consistent |
| E.4-12 | E.4 | The UTC Offset (14) is as in ISO 8601, and the Timezone (15) a name of the IANA database. A server can write both | Client | Yes | `a_utc_offset_and_a_time_zone_have_their_form`, `what_our_objects_cannot_hold_is_not_consistent_and_changes_nothing`. What any server writes is checked. The client does not carry the database, so for a time zone it checks the form of the name, and up to 64 bytes. An application that has the database gives `knows_timezone`, which refuses a name that is not in it. What the application itself sets is not checked |
| E.4-13 | E.4 | The Battery Level (9) and the Battery Status (20) are only valid for an internal battery, which is a power source (6) of the kind 1 | Client | Partly | `the_device_object_has_what_it_is_given`. The application gives all three, and nothing compares them |
| E.4-14 | E.4 | The other values are what the table says, each in its unit | Client | Does not apply | The application gives them |

## E.5 Connectivity Monitoring

| Rule | 1.0.2 | What it says | For | Have | Shown by |
|---|---|---|---|---|---|
| E.5-1 | E.5 | The object is as in its table | Client | Yes | `the_objects_are_those_of_the_tables`, `a_server_sees_of_the_network_what_the_device_knows` |
| E.5-2 | E.5 | A Network Bearer (0) and each that is available (1) is a number from the list | Client | Yes | `a_network_has_its_number_in_the_table`, `a_network_that_a_bootstrap_server_writes_keeps_its_number`, `a_server_sees_of_the_network_what_the_device_knows`. A network that has only a range, and no number of its own, cannot be given |
| E.5-3 | E.5 | The Link Utilization (6) is from 0 to 100, and the network and country codes (9 and 10) from 0 to 999 | Client | Yes | `what_is_out_of_its_range_a_bootstrap_server_cannot_write`, `our_objects_say_nothing_that_is_out_of_the_ranges_of_their_tables`. When the application sets one that is not, a server that reads it gets 5.00 |
| E.5-4 | E.5 | The other values are what the table says for the kind of network, each in its unit | Client | Does not apply | The application gives them |

## E.6 Firmware Update

| Rule | 1.0.2 | What it says | For | Have | Shown by |
|---|---|---|---|---|---|
| E.6-1 | E.6 | A client with this object has block-wise transfers | Client | Yes | `a_package_may_be_larger_than_what_fits_in_memory`, `leshan_pushes_a_package_of_several_hundred_kib_and_has_it_installed` |
| E.6-2 | E.6 | A server has them | Server | Yes | `a_package_goes_to_the_bootloader_whatever_the_time_it_takes`, `each_operation_is_sent_and_answered_as_the_specification_has_it` |
| E.6-3 | E.6 | A constrained device should fetch a package over CoAP | Client | Does not apply | The application fetches it, and says with which protocols it can |
| E.6-4 | E.6 | The object is as in its table | Client | Yes | `the_objects_are_those_of_the_tables`. With the feature `firmware-update` |
| E.6-5 | E.6 | The Package URI (1) has up to 255 bytes, and its scheme says which protocol to use | Client | Yes | `a_uri_that_cannot_be_fetched_never_reaches_the_firmware` |
| E.6-6 | E.6 | The download begins as soon as it can once the URI is there | Client | Yes | `a_package_is_fetched_from_a_uri`. The application is asked for it at once |
| E.6-7 | E.6 | Update (2) can be executed only when the State (3) is Downloaded | Client | Yes | `a_package_is_stored_piece_by_piece_and_installed`, `an_empty_package_or_uri_cancels` |
| E.6-8 | E.6 | The State is Downloaded once the package is written, or fetched | Client | Yes | `a_package_is_stored_piece_by_piece_and_installed`, `a_package_is_fetched_from_a_uri` |
| E.6-9 | E.6 | An empty Package URI, or a Package of nothing, sets the State to Idle and the Update Result (5) to 0 | Client | Yes | `an_empty_package_or_uri_cancels`. Not while a package is [being installed](../CONFORMANCE.md#questions-of-reading) |
| E.6-10 | E.6 | Update sets the State to Updating, and then to Idle when it worked | Client | Yes | `a_package_is_stored_piece_by_piece_and_installed`, `an_update_that_is_being_installed_goes_on`, `an_update_goes_on_after_a_restart`. In 1.0.2 (E.6) the client then also changes the Firmware Version of the Device object, which the application does here |
| E.6-11 | E.6 | When it failed, the State is Downloaded again | Client | Yes | `an_install_that_fails_leaves_the_package` |
| E.6-12 | E.6 | The Update Result is 0 again when a download or an update begins | Client | Yes | `an_update_that_is_tried_again_has_no_result_until_it_is_over`, `a_package_is_fetched_from_a_uri`, `each_server_is_told_whatever_one_of_them_does`, `a_transfer_that_begins_again_is_stored_from_the_start` |
| E.6-13 | E.6 | It says how it went, with the number for that | Client | Yes | `a_package_is_stored_piece_by_piece_and_installed`, `an_install_that_fails_leaves_the_package`, `a_fetch_that_fails_says_why`, `a_transfer_ends_with_its_connection`, `leshan_gives_a_uri_and_our_client_says_how_it_went`. The application says what went wrong |
| E.6-14 | E.6 | It is 9 for a URI with a protocol that the client does not have | Client | Yes | `a_uri_that_cannot_be_fetched_never_reaches_the_firmware` |
| E.6-15 | E.6 | PkgName (6) and PkgVersion (7) have up to 255 bytes | Client | Yes | `the_package_has_a_name_and_a_version_when_the_application_says_so`. The application sets them. A server that reads a longer one gets 5.00 |
| E.6-16 | E.6 | A server gives no URI with a protocol that the client does not have | Server | Yes | `a_package_uri_has_no_protocol_that_the_device_is_known_not_to_have`, `a_notification_says_which_protocols_the_device_has_for_a_package`. `a_device_can_send_which_protocols_it_has_for_a_package`. The server goes by what the device last said of 8 since it registered: in a Send, and in an answer to a Read or an Observe, also a composite one, of 8 or of what is above it. When such an answer has no 8, or is 4.04, it is CoAP, the default of the table. Until the device says something the server cannot know, and a device that does not have the protocol says so in the Update Result (5) |
| E.6-17 | E.6 | A server ignores a protocol in 8 that it does not know | Server | Yes | `the_values_of_each_object_of_the_specification_have_their_types`. The application gets its number with the others |
| E.6-18 | E.6 | The Firmware Update Delivery Method (9) says whether the client takes a package, a URI or both | Client | Yes | `a_device_may_take_only_one_of_push_and_pull`, `a_package_is_fetched_from_a_uri`, `a_package_is_stored_piece_by_piece_and_installed` |
| E.6-19 | E.6 | The State (3) is Downloading while the package comes | Client | Yes | `a_server_that_observes_the_state_is_told_of_each_change` |
| E.6.1-1 | E.6.1 | What goes wrong in an update only the Update Result says | Client | Yes | `what_is_wrong_with_a_whole_package_only_the_result_says`, `a_uri_that_cannot_be_fetched_never_reaches_the_firmware`. What a Write itself is answered is a [question of reading](../CONFORMANCE.md#questions-of-reading) |
| E.6.3-1 | E.6.3 | The instances of objects that the new firmware does not have are deleted | Client | Does not apply | The new firmware gives the client the objects that it has, and no others are there |

## E.7 Location

| Rule | 1.0.2 | What it says | For | Have | Shown by |
|---|---|---|---|---|---|
| E.7-1 | E.7 | The object is as in its table | Client | Yes | `the_objects_are_those_of_the_tables`, `a_server_learns_of_the_location_when_the_device_knows_it`. Until the device knows where it is, there is no instance |
| E.7-2 | E.7 | A server can read it, and not write it | Client | Yes | `a_server_reads_the_network_and_the_location_and_cannot_change_them`, `the_objects_are_those_of_the_tables` |
| E.7-3 | E.7 | The values are what the table says, each in its unit and for WGS 84 | Client | Does not apply | The application gives them |

## E.8 Connectivity Statistics

| Rule | 1.0.2 | What it says | For | Have | Shown by |
|---|---|---|---|---|---|
| E.8-1 | E.8 | The object is as in its table | Client | Yes | `the_objects_are_those_of_the_tables` |
| E.8-2 | E.8 | Start (6) sets 0 to 5 to 0, and the client begins to count | Client | Partly | `a_start_sets_all_that_is_counted_to_0`, `a_server_starts_and_stops_the_statistics`. The object sets them to 0, and the application counts |
| E.8-3 | E.8 | It stops when the Collection Period (8) is over, and with 0 only at a Stop | Client | Partly | `a_server_starts_and_stops_the_statistics`. The application has to stop then |
| E.8-4 | E.8 | Stop (7) ends the counting, and leaves 0 to 5 as they are | Client | Partly | `a_server_starts_and_stops_the_statistics`. The object leaves them, and the application has to stop |
| E.8-5 | E.8 | The data that is counted has all headers from IP on, and nothing below | Client | Does not apply | The application counts |

## E.9 OSCORE

| Rule | 1.0.2 | What it says | For | Have | Shown by |
|---|---|---|---|---|---|
| E.9-1 | – | What the object has, who changes it, and that one instance of it is for one of the Security object | Client | Does not apply | No OSCORE, which is optional. A server that asks for the object gets 4.01: see 6.3-4 of [Core](core.md) |
