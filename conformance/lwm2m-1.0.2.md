# LwM2M 1.0.2

LwM2M 1.0.2, OMA-TS-LightweightM2M-V1_0_2-20180209-A: the rules that only it has, or that it has in another way than 1.1.1. [CONFORMANCE.md](../CONFORMANCE.md#rules-of-the-text) says how to read this, and has the totals.

Most rules of 1.0.2 are in 1.1.1 too, and have their row on the page of [Core](core.md), of [its objects](core-objects.md) or of [Transport](transport.md), with the section of 1.0.2 beside it. `scripts/conformance.sh "LwM2M 1.0.2"` runs the tests of these and of the rows here. Where 1.0.2 only says less, such as that something should be so that has to be in 1.1, the row there says it, and there is none here.

The rules are in our own words. A client goes by them when it registers as 1.0, and a server with a client that does. By default our client registers as 1.1.

## 5 Interfaces

### 5.1 Attributes

| Rule | What it says | For | Have | Shown by |
|---|---|---|---|---|
| 5.1.2-1 | A `pmax` that is less than `pmin` is ignored, and one that is the same counts | Client | Yes | `a_pmax_that_is_the_same_as_pmin_counts_in_1_0_only`. In 1.1.1 one that is the same is ignored too |

### 5.2 Bootstrap

| Rule | What it says | For | Have | Shown by |
|---|---|---|---|---|
| 5.2-1 | A bootstrap server has both ways: the client asks, or the bootstrap server starts | Bootstrap server | Yes | `the_client_of_this_workspace_ends_up_with_the_configuration`, `the_server_starts_with_a_client_that_did_not_ask`, `the_bootstrap_server_moves_a_device_that_lets_it_to_another_server`, and over DTLS `a_bootstrap_server_connects_to_a_device_that_has_no_session`, `a_device_that_waits_for_its_bootstrap_server_makes_a_session_for_each_bootstrap` |
| 5.2.3.3-1 | A client gives its name when it asks for a bootstrap (also 5.2.7.1) | Client | Yes | `the_parameters_are_written_as_each_version_has_them`, `a_device_of_1_0_says_less` |
| 5.2.3.4-1 | A bootstrap that the bootstrap server starts goes on as one that the client asked for, with the same steps and the same end | All | Yes | `the_server_starts_with_a_client_that_did_not_ask`, `the_bootstrap_server_can_start_once_the_device_lets_it`. A client takes it only when the application [turns that on](../CONFORMANCE.md#where-we-differ-on-purpose), and need not have it |
| 5.2.4-1 | A client asks for a bootstrap when none of its servers takes it, or it has none, and the bootstrap server has not started one within the ClientHoldOffTime | Client | Yes | `a_device_of_1_0_bootstraps_only_when_all_servers_fail`, `a_bootstrap_waits_for_the_hold_off_time`, `the_bootstrap_server_can_be_first_during_the_hold_off_time`. What the application sets for the resource of 1.1 (`/1/x/16`), which 1.0 does not have, does not count. How soon after the last bootstrap has [limits](../CONFORMANCE.md#where-we-differ-on-purpose) |
| 5.2.4-2 | A bootstrap server can start one only as long as the client has its account | Client | Yes | `the_bootstrap_server_can_start_once_the_device_lets_it` |
| 5.2.5-1 | A bootstrap has a session and keys of its own, other than those for the servers | All | Yes | `over_dtls_each_bootstrap_has_a_connection_of_its_own`, `an_endpoint_bootstraps_and_each_server_gets_its_own_key`, `a_device_registers_with_the_key_it_is_given`. Each account has a session of its own, and the section asks for that or for keys of its own. Whoever sets up the accounts chooses the keys, and nothing compares them |
| 5.2.5-2 | Whoever begins a bootstrap makes a new secure session for it | All | Yes | `over_dtls_each_bootstrap_has_a_connection_of_its_own`, `a_bootstrap_that_the_device_begins_has_a_connection_of_its_own`, `a_bootstrap_server_connects_to_a_device_that_has_no_session`, `a_server_does_not_start_in_the_session_that_a_device_is_configured_in`, `a_server_does_not_start_in_a_session_in_which_the_device_has_sent_anything`. A bootstrap server makes the session itself, or takes one that the device has made for this and in which nothing was sent yet. It does not check that the session of a device that asks is new |
| 5.2.5-3 | When a bootstrap has changed the URI, the mode or the keys of a server, the client ends the session with it and makes a new one | Client | Yes | `a_server_whose_key_a_bootstrap_changes_gets_a_new_connection`, `an_endpoint_gets_a_new_session_when_a_bootstrap_changes_the_key_of_a_server`, `a_client_by_itself_gets_a_new_session_when_a_bootstrap_changes_its_key`, `a_client_that_has_given_up_registers_with_the_key_that_a_bootstrap_gives_it`. An application that runs the state machine `Client` itself is told that it has to (`a_client_by_itself_is_told_when_a_bootstrap_has_changed_its_account`). With the `Endpoint` on Embassy it is [not tested](../CONFORMANCE.md#not-tested) that the session is new |
| 5.2.7.3-1 | In a Bootstrap-Discover the Security instance of a server has its Short Server ID, and not its URI | Client | Yes | `a_device_of_1_0_says_less`, `the_client_of_this_workspace_says_what_it_has` |
| 5.2.7.3-2 | The answer begins with the version of LwM2M, in the examples without a link | All | Yes | `a_device_of_1_0_says_less`, `the_version_of_lwm2m_is_read_as_the_examples_of_1_0_have_it`. A client writes it [with the link `</>`](../CONFORMANCE.md#questions-of-reading), as in 1.1. A bootstrap server reads both |

### 5.3 Client Registration

| Rule | What it says | For | Have | Shown by |
|---|---|---|---|---|
| 5.3.1-1 | A Register has the name of the client | Both | Yes | `only_lwm2m_1_0_requires_the_endpoint_name`, `a_name_from_an_address_it_may_not_come_from_is_refused` |
| 5.3.1-2 | The binding in a Register or an Update is that of the Server object (`/1/x/7`) | Client | Partly | `a_client_registers_with_the_binding_of_the_server_object`, `a_server_of_1_0_turns_queue_mode_on_and_off`, `queue_mode_of_1_0_that_the_server_object_does_not_have_is_an_error`, `our_client_of_1_0_takes_and_gives_what_leshan_asks_for`. Without what the client does not have, by 5.3.1.1-2: with `UQS` there it registers with `UQ`. When it has nothing of that, such as with `S`, it registers with what the application gives |
| 5.3.1.1-1 | A binding is one of `U`, `UQ`, `S`, `SQ`, `US` and `UQS` | Both | Yes | `each_version_has_its_bindings`, `a_binding_that_the_device_cannot_work_with_is_refused` |
| 5.3.1.1-2 | The binding of the Server object is what counts, as far as the client has it | Client | Yes | `a_client_registers_with_the_binding_of_the_server_object`, `a_bootstrap_takes_a_binding_without_udp_from_1_1_on` |
| 5.3.1.1-3 | With a `Q` in it the server keeps its requests until the client is there | Server | Yes | `requests_wait_for_a_device_that_sleeps_and_go_in_order`, `a_version_1_0_client_registers_and_turns_queue_mode_off` |

### 5.4 Device Management and Service Enablement, and 5.5 Information Reporting

| Rule | What it says | For | Have | Shown by |
|---|---|---|---|---|
| 5.4-1 | A client ignores the operations of its servers while a bootstrap goes on that the bootstrap server has started | Client | Yes | `other_servers_are_ignored_while_the_bootstrap_server_configures_the_device` |
| 5.5-1 | Those of information reporting too | Client | Yes | `other_servers_are_ignored_while_the_bootstrap_server_configures_the_device`. A client takes no request at all from them then |

## 6 Identifiers and Resources

| Rule | What it says | For | Have | Shown by |
|---|---|---|---|---|
| 6.4-1 | A server has plain text, opaque, TLV and the JSON of 1.0 | Server | Yes | `leshan_takes_and_gives_the_json_of_1_0`, `a_device_of_1_0_may_answer_in_its_json`, `leshan_takes_and_gives_a_value_of_each_type_in_each_format` |
| 6.4-2 | A client has TLV | Client | Yes | `our_client_of_1_0_takes_and_gives_what_leshan_asks_for`, `with_several_servers_and_no_rights_a_server_of_1_0_may_only_discover` |
| 6.4.4-1 | The JSON has the form of the table: a base name, a base time, and a list of values with a name, a time, and one of the four kinds of a value. The list has at least one | Both | Yes | `the_json_of_1_0_is_as_in_its_examples`, `malformed_json_of_1_0_is_refused`, `a_client_of_1_0_lists_its_json_and_answers_in_it`, `a_client_of_1_0_takes_its_json`, `a_request_in_the_json_of_1_0_has_a_value_and_no_time`. A client that has no value to give, as of an object without instances, answers with an empty payload, as 8.2.5 lets it. Leshan 2.0.0-M18 does not read that in this format, and does in TLV, which is the default. A server refuses to write without a value. An empty list is read too |
| 6.4.4-2 | The base name and the name of a value make its path | Both | Yes | `the_json_of_1_0_is_as_in_its_examples`, `names_in_the_json_of_1_0_are_read_with_the_alternate_path_and_without` |
| 6.4.4-3 | The time of a value is its own and the base time added, each 0 when it is not there. Above 0 it is since 1970, and else relative to now | Both | Yes | `the_json_of_1_0_is_as_in_its_examples`, `values_with_times_are_read_from_the_json_of_1_0`, `the_json_of_1_0_has_a_history_too` |
| 6.4.4-4 | There are times only in a notification | Both | Yes | `the_json_of_1_0_has_a_history_too`, `a_client_of_1_0_lists_its_json_and_answers_in_it`, `a_request_in_the_json_of_1_0_has_a_value_and_no_time`. A server refuses to write one |
| 6.4.4-5 | No object instance is in an answer more than once, also when object links lead to it | Client | Yes | `a_client_of_1_0_lists_its_json_and_answers_in_it`. It gives what was asked for, and does not follow links |

## 7 Security

### 7.1 UDP Channel Security

| Rule | What it says | For | Have | Shown by |
|---|---|---|---|---|
| 7.1.6-1 | When the bootstrap server starts a bootstrap, it is the client of DTLS, and the client of LwM2M is the server of DTLS | All | Partly | `a_bootstrap_server_connects_to_a_device_that_has_no_session`, `a_server_connects_to_a_device_with_each_kind_of_credentials`, `a_device_takes_no_handshake_until_the_application_lets_it`. On Tokio. `lwm2m-embassy` does not support this mode over DTLS: a device on Embassy is never the server of DTLS, as that would take flash and RAM for a second side of the handshake, for a mode that is optional (BOOT-005-C-O) and that 1.1 does not have. There a bootstrap server can only start one in a session that the device has made, as it also can on Tokio |
| 7.1.6-2 | What a client that is the server of DTLS sees to about its name, its certificate and its URI | Client | Partly | `a_server_asks_a_device_for_its_endpoint_name_with_each_kind_of_credentials`, `a_device_has_the_same_identity_whoever_connects`, `a_device_that_a_server_connects_to_has_its_name_in_its_certificate`. The name that it is asked for, its own and that of its credentials are the same [where they can be](../CONFORMANCE.md#where-we-differ-on-purpose). Its Server URI is that of the bootstrap server. This is on Tokio, as `lwm2m-embassy` does not support this mode over DTLS (7.1.6-1) |
| 7.1.7-1 | A client has pre-shared keys, with one of the two cipher suites of a server | Client | Yes | `our_client_talks_with_leshan_over_dtls_and_ipv4`, `a_client_and_a_server_talk_with_each_cipher_suite`, `it_registers_with_its_key_and_the_server_gets_to_the_objects`. On Embassy with the feature `dtls` |
| 7.1.9-1 | What only 1.0.2 has for certificates: the client has that of the server itself and no other, and one for an IP address has the address in it | All | Yes | `our_client_talks_with_leshan_with_certificates`, `a_client_refuses_a_server_with_another_certificate`, `a_client_of_lwm2m_1_0_compares_the_name_of_a_server_whose_certificate_it_knows`, `a_server_without_a_name_has_a_certificate_with_its_address`. On Tokio, as on Embassy there are no certificates. It is what an account has without the resources 13 and 15, which 1.0.2 does not have |

### 7.3 Access Control

| Rule | What it says | For | Have | Shown by |
|---|---|---|---|---|
| 7.3-1 | The only server of a client has all rights to all of its objects and instances. When there are instances of the Access Control object, what 7.3.1 says of them goes for it too | Client | Yes | `the_only_server_has_all_rights_in_1_0`, `the_only_server_in_1_0_creates_and_changes_rights_only_as_the_instances_say`. With such instances a Create takes its right, and only the owner changes one. All else the only server may do, [whatever they say](../CONFORMANCE.md#questions-of-reading) |
| 7.3-2 | With several servers there are instances of the Access Control object, and they say what each may do (also 7.3.1.3) | Client | Yes | `a_device_of_1_0_with_several_servers_and_no_rights_is_not_consistent`, `several_servers_of_1_0_have_no_right_while_there_are_no_instances`, `with_several_servers_and_no_rights_a_server_of_1_0_may_only_discover`, `leshan_has_to_give_our_client_of_1_0_rights_with_several_servers`. A bootstrap without them is refused. When the application gives the client several servers and no such instance, none of them has a right to anything, as none can be found (7.3.2.1). It is so without the feature `access-control` too |

## 8 Transport Layer Binding and Encodings

| Rule | What it says | For | Have | Shown by |
|---|---|---|---|---|
| 8.2.5-1 | The arguments of an Execute are plain text | Both | Yes | `each_operation_is_sent_and_answered_as_the_specification_has_it`, `the_arguments_of_an_execute_may_be_in_senml`. As 1.0 a client refuses any other format |

## Appendix E, the objects

| Rule | What it says | For | Have | Shown by |
|---|---|---|---|---|
| E-1 | Each object is in the version 1.0, with the resources of its table | Client | Yes | `the_objects_of_a_client_of_1_0_are_those_of_its_tables`, `a_client_of_1_0_has_the_objects_of_1_0`, `a_device_of_1_0_does_not_have_the_resources_of_1_1`, `a_client_of_1_0_lists_its_json_and_answers_in_it`. The resources for SMS (6 to 9) of the Security object, and ExtDevInfo (22) of the Device object are optional, and not there. An object of the application learns from `Object::client_is` which version it is |
| E.4-1 | The Supported Binding and Modes of the Device object (16) are a combination of `U` or `UQ` and `S` or `SQ` | Client | Yes | `the_device_object_shows_the_binding_of_the_client`, `an_object_behind_a_pointer_is_told_what_the_client_is_before_a_bootstrap`, `a_bootstrap_server_cannot_give_the_device_another_binding`. It is `UQ` when the application gives the client Queue Mode, and else `U`, also while a server has [turned it on](#53-client-registration) with its Binding |
| E.6-1 | After an update the client gives the Firmware Version of the Device object (3), if it is there, the new version | Client | Partly | `the_device_object_has_what_it_is_given`. The application installs the package, and gives the Device object its Firmware Version. Nothing compares the two |
