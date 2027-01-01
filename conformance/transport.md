# Transport 1.1.1

LwM2M 1.1.1, Transport Binding Specification, rule by rule: sections 5 and 6, with appendices C and D. Appendix B is in the [lists](../CONFORMANCE.md). [CONFORMANCE.md](../CONFORMANCE.md#rules-of-the-text) says how to read this, and has the totals. `scripts/conformance.sh "Transport 1.1.1"` runs the tests.

The rules are in our own words. "1.0.2" is the section of LwM2M 1.0.2 with the same rule, or with one that differs only in what 1.1 added, and "–" is for a rule that is new in 1.1, or that 1.0.2 has in another way. What it has instead, or says less of, is in the last column. How a message of CoAP looks and how often it is sent is on the pages of the RFCs, and what an operation does is on the page of [Core](core.md).

DTLS is in `lwm2m-tokio`, with pre-shared keys, raw public keys and certificates, and in `lwm2m-embassy` with the feature `dtls`, with pre-shared keys only. Raw public keys and certificates are optional for a client, so a row about them is a yes when `lwm2m-tokio` has what it says.

"Server" is an LwM2M server, and not a bootstrap server unless it says so. "All" is for both of them and the client.

## 5.1 Security Requirements

| Rule | 1.0.2 | What it says | For | Have | Shown by |
|---|---|---|---|---|---|
| 5.1-1 | 7.1.1 | A client and its server, and a client and its bootstrap server, authenticate each other before they exchange anything | All | Yes | `our_client_talks_with_leshan_over_dtls_and_ipv4`, `leshans_client_registers_with_us_over_dtls_and_ipv4`, `a_device_registers_with_the_key_it_is_given`, `it_registers_with_its_key_and_the_server_gets_to_the_objects`. Over DTLS. Without it (5.3) nobody is authenticated |
| 5.1-2 | 7.1.1 | What they send each other is encrypted, and its integrity protected | All | Yes | `a_message_in_the_clear_is_never_taken`, `datagrams_that_are_damaged_do_no_harm`, `our_client_talks_with_leshan_over_dtls_and_ipv4`, `forged_datagrams_do_not_end_a_session`. The same. Without DTLS all is sent in the clear, also the keys that a bootstrap server gives |
| 5.1-3 | – | What is recorded and sent again is not taken twice | All | Yes | `a_datagram_that_is_recorded_and_sent_again_is_not_taken_twice`. Over DTLS |
| 5.1-4 | – | A response is bound to its request in a way that nobody else can change | All | Yes | `an_observation_takes_values_only_from_its_session_and_goes_on_in_the_next`, `a_response_that_matches_no_request_is_rejected`. Over DTLS, by the token in the session. How tokens are used is in [RFC 7252](rfc7252.md), section 5.3 |
| 5.1-5 | – | A client can verify that certain requests are fresh | Client | Yes | `what_changes_something_is_done_only_with_an_echo_option_when_that_is_turned_on`. [Off by default](../CONFORMANCE.md#where-we-differ-on-purpose), see 5.7-1 |
| 5.1-6 | – | A large message, such as a firmware package, goes in parts that are each verified | All | Yes | `a_block_fits_in_the_smallest_ipv6_packet`, `a_block_over_the_next_connection_is_not_joined`. Over DTLS, in blocks that are each a record of their own |
| 5.1-7 | – | What is stored, such as keys and sensor data, is protected against others | All | Does not apply | The application stores it |
| 5.1-8 | – | All of this also holds through nodes between them, whether these know of LwM2M or not | All | Does not apply | There is no OSCORE, which is there for that. DTLS ends where the session does, and none of the three is such a node |

## 5.2 TLS/DTLS-based Security

| Rule | 1.0.2 | What it says | For | Have | Shown by |
|---|---|---|---|---|---|
| 5.2.1-1 | 7.1.2 | CoAP over UDP is secured with DTLS 1.2, as section 9 of RFC 7252 has it | All | Partly | `a_client_registers_updates_and_deregisters`, `our_client_talks_with_leshan_over_dtls_and_ipv4`, `it_registers_with_its_key_and_the_server_gets_to_the_objects`. That section also has raw public keys as mandatory, which `lwm2m-embassy` does not have. Its rules are on the page of [RFC 7252](rfc7252.md) |
| 5.2.1-2 | – | DTLS should be as RFC 7925 profiles it | All | Partly | `a_client_and_a_server_talk_with_each_cipher_suite`, `a_device_asks_for_the_name_of_its_account_with_each_kind_of_credentials`. It has the cipher suites and the curve of the profile, and can ask for a server by its name (SNI). It resumes sessions (6.5-7), and a client can ask for small records (`no_record_carries_more_than_a_client_has_asked_for`, `large_values_come_through_with_small_records_both_ways`, `a_device_gets_a_large_configuration_with_small_records`, `a_device_with_small_records_gets_and_sends_no_long_datagram`, `leshan_reads_a_long_value_of_our_client_with_small_records`). [What it lacks](../CONFORMANCE.md#what-rfc-7925-has-and-ours-does-not) is among other things a URL in place of a certificate |
| 5.2.1-3 | 7.1.2 | The state of a session should be kept for as long as is safe | All | Partly | `a_session_goes_on_until_the_next_one_is_there`, `a_session_with_nothing_from_the_client_ends`, `a_session_is_good_for_a_day_after_its_full_handshake`. A server ends a session that it hears nothing in for long. Both ends then still have it in memory, for a new handshake, until 24 hours after the full one. It is not kept over a restart |
| 5.2.1-4 | 7.1.2 | Servers, bootstrap servers and clients have different keys, and each client its own | All | Does not apply | Who sets up the devices and the servers gives them |
| 5.2.3-1 | – | For ECDHE there is the group secp256r1 | All | Yes | `a_client_offers_secp256r1_and_no_small_curve`, `a_client_and_a_server_talk_with_each_cipher_suite`. On Embassy there is no suite with ECDHE, and so no group |
| 5.2.3-2 | – | No group has less than 255 bits | All | Yes | `a_client_offers_secp256r1_and_no_small_curve`, `a_server_takes_no_client_that_has_only_small_curves` |
| 5.2.4-1 | 7.1.4 | The resources of the Security object say how to talk with a server and with a bootstrap server | Client | Yes | `a_device_registers_with_the_key_it_is_given`, `credentials_are_what_their_resources_say` |
| 5.2.4-2 | 7.1.4 | They also protect what a client fetches from a firmware repository | Client | Does not apply | The application fetches a package |
| 5.2.4-3 | 7.1.4 | A smartcard should have a secure channel to the client | Client | Does not apply | No smartcard |
| 5.2.4-4 | 7.1.4 | A client comes with the account of a server or of a bootstrap server, with credentials that no other device has, and with no key that can be guessed | Client | Does not apply | Who makes the device gives them |
| 5.2.4-5 | 7.1.4 | A client that can ask for a bootstrap can do so with a strong pre-shared key, or with a raw public key or a certificate | Client | Yes | `our_client_is_configured_by_leshan_over_dtls_and_registers_with_the_key_it_got`, `our_client_with_a_raw_public_key_is_configured_by_leshan`, `our_client_with_a_certificate_is_configured_by_leshan`, `an_endpoint_bootstraps_and_each_server_gets_its_own_key`. On Embassy with a pre-shared key |
| 5.2.4-6 | 7.1.4 | A bootstrap server takes pre-shared keys, raw public keys and certificates | Bootstrap server | Yes | `leshans_client_is_configured_by_us_over_dtls_and_registers_with_the_key_it_got`, `leshans_client_with_a_raw_public_key_is_configured_by_us`, `leshans_client_with_a_certificate_is_configured_by_us` |
| 5.2.4-7 | 7.1.11 | What holds for certificates that the client gets over EST | All | Does not apply | It is optional, and not there: an account with the Security Mode 4 is refused (E.1-6 of [the objects](core-objects.md)) |
| 5.2.5-1 | E.1.3 | When a bootstrap server deletes a Security instance, the Server instance of the same server goes too | Client | Yes | `the_server_object_of_a_deleted_account_goes_with_it` |
| 5.2.5-2 | E.1.3 | So does an instance that only that server could get to, with its rights | Client | Partly | `what_only_a_deleted_server_could_get_to_goes_but_for_the_device_object`, `an_account_that_only_a_deleted_server_could_get_to_goes_and_has_to_be_written_again`. Not the Device object, which [no Delete affects](../CONFORMANCE.md#where-we-differ-on-purpose), nor what the bootstrap server has [written in the same bootstrap](../CONFORMANCE.md#where-we-differ-on-purpose) (`what_a_bootstrap_server_has_written_does_not_go_with_an_account_that_it_deletes_then`) |
| 5.2.5-3 | E.1.3 | Where others can get to the instance as well, the entry of that server goes from its rights | Client | Partly | `what_an_account_takes_with_it_is_what_the_text_says`, `a_server_whose_account_is_deleted_leaves_no_rights`. Not rights that the bootstrap server has [written in the same bootstrap](../CONFORMANCE.md#where-we-differ-on-purpose): they stay for the account that it writes next. An [option](../CONFORMANCE.md#protections-off-by-default) of the application keeps more |
| 5.2.5-4 | E.1.3 | When that server was the owner, the one with the most of the rights to write and delete is the next, and any of those that have as many | Client | Partly | `the_next_owner_is_who_may_write_and_delete`, `an_owner_that_was_not_written_goes_though_the_rights_were`. Not an owner that the bootstrap server has [written in the same bootstrap](../CONFORMANCE.md#where-we-differ-on-purpose) |
| 5.2.5-5 | E.1.3 | The observations of that server go | Client | Yes | `a_server_whose_account_is_gone_gets_to_nothing_any_more` |
| 5.2.6-1 | 7.1.5 | A server compares the name that a client gives with the identity in the handshake, as equal or in a table | All | Yes | `a_client_registers_only_under_the_name_of_its_identity`, `a_device_gets_only_the_configuration_of_its_identity`, `the_application_can_say_which_endpoint_an_identity_is`, `no_identity_updates_or_ends_the_registration_of_another`. A bootstrap server too |
| 5.2.6-2 | 7.1.5 | When they do not match, the client gets 4.00 | Server | Yes | `a_client_registers_only_under_the_name_of_its_identity`, `a_device_gets_only_the_configuration_of_its_identity`. An application with a comparison of its own chooses the code |
| 5.2.7-1 | – | The client of LwM2M is always the client of DTLS | All | Yes | `a_client_registers_updates_and_deregisters`, `a_server_cannot_start_with_a_device_that_has_no_session`, `a_device_takes_no_handshake_until_the_application_lets_it`. It is so unless the application of a bootstrap server and that of a device both ask for what 1.0.2 (7.1.6) has, where the bootstrap server is the client of DTLS when it starts a bootstrap |
| 5.2.8.1-1 | 7.1.7 | A server with pre-shared keys has TLS_PSK_WITH_AES_128_CCM_8 and TLS_PSK_WITH_AES_128_CBC_SHA256 | Server | Yes | `leshans_clients_that_have_only_cbc_register_with_us`, `a_client_and_a_server_talk_with_each_cipher_suite`, `a_client_with_a_better_cipher_suite_than_cbc_gets_that`. The second only with a client that has no other, and the application [can turn it off](../CONFORMANCE.md#what-the-application-can-have-otherwise) |
| 5.2.8.1-2 | – | A client has TLS_PSK_WITH_AES_128_CCM_8 | Client | Yes | `our_client_talks_with_leshan_over_dtls_and_ipv4`, `a_client_and_a_server_talk_with_each_cipher_suite`, `it_registers_with_its_key_and_the_server_gets_to_the_objects`. In 1.0.2 (7.1.7) one of the two suites of a server is enough |
| 5.2.8.1-3 | 7.1.7 | The Security Mode is 0, the identity is in the Public Key or Identity, and the key in the Secret Key | Client | Yes | `credentials_are_what_their_resources_say`, `a_device_registers_with_the_key_it_is_given` |
| 5.2.8.1-4 | 7.1.7 | The Server Public Key is not used then | Client | Yes | `credentials_are_what_their_resources_say`. What is in it is ignored |
| 5.2.8.1-5 | E.1.1.1 | An identity can have up to 128 bytes, and a key up to 64 | All | Yes | `keys_and_identities_have_a_size`. An identity up to 1,024, and a key up to 256 |
| 5.2.8.2-1 | 7.1.8, E.1.1.2 | What holds for raw public keys: the cipher suites, the form of the keys, and what is compared with what | All | Yes | `our_client_talks_with_leshan_with_raw_public_keys`, `leshans_clients_register_with_us_with_every_kind_of_credentials_on_one_port`, `leshans_clients_that_have_only_cbc_register_with_us`, `a_client_refuses_a_server_with_another_raw_public_key`, `a_client_whose_raw_public_key_is_not_known_is_told_so_at_once`, `an_account_with_a_key_of_no_use_names_its_resource`. On Embassy there are none, which a client can do without |
| 5.2.8.3-1 | 7.1.9, E.1.1.3 | What holds for certificates: the cipher suites, the form of the keys, what a client compares, and which server it says it wants (SNI) | All | Partly | `our_client_talks_with_leshan_with_certificates`, `leshans_clients_register_with_us_with_every_kind_of_credentials_on_one_port`, `leshans_clients_that_have_only_cbc_register_with_us`, `a_server_has_a_certificate_with_its_name`, `only_a_certificate_that_is_not_known_in_full_needs_the_name`, `without_a_name_in_its_account_a_device_asks_for_the_host_only_with_a_certificate`. On Embassy there are none, which a client can do without. Below an authority with name constraints on directory names every certificate is refused, which a right one must not be. [A patch](../CONFORMANCE.md#name-constraints-on-directory-names) has the names compared. What is compared when only the key is known, and which constraints of an authority count, is in [where we differ](../CONFORMANCE.md#where-we-differ-on-purpose) |
| 5.2.8.4-1 | – | How a certificate is compared where there is no DNS | All | Yes | `a_server_at_an_ip_address_that_is_known_by_its_key_has_that_or_its_sni_name`, `a_device_is_given_the_authority_and_the_name_of_its_server`. With the name in the SNI resource (`/0/x/14`). Without one the address has to be in the certificate, as 1.0.2 (7.1.9) has it. On Tokio, as on Embassy there are no certificates |
| 5.2.8.5-1 | 7.1.9 | A client with certificates knows the time | Client | Yes | `without_the_time_no_certificate_is_accepted`, `a_certificate_that_is_known_has_to_be_valid_too`. Without the time none is taken. On Embassy there are no certificates |
| 5.2.8.5-2 | – | A client should verify that a request to set the Current Time is fresh | Client | Partly | `what_changes_something_is_done_only_with_an_echo_option_when_that_is_turned_on`, as for any Write. [Off by default](../CONFORMANCE.md#where-we-differ-on-purpose) |
| 5.2.8.6-1 | – | A client finds out when a certificate has been revoked | Client | No | No test. The client does not ask whether one has been revoked. Each of the three ways in the text is optional, and OCSP and lists of revoked certificates are not used by the profile for such devices: it leaves that to a software update (RFC 7925, section 4.4.3). With CoAP it "requires further study" (RFC 7252, section 9.1.3.3), and the stapling that the text names is not recommended any more (RFC 9325, section 7.5). What a bootstrap or the application can do is to give the client other credentials, which is the third way. There is an issue for a client that is told which certificates are revoked |
| 5.2.8.7-1 | – | What each Certificate Usage has the client compare | Client | Yes | `each_certificate_usage_is_what_the_specification_says`, `an_account_says_how_the_certificate_of_its_server_is_checked`, `leshans_client_checks_our_certificate_with_every_usage_and_we_follow_its_own`. On Embassy there are no certificates |
| 5.2.9-1 | – | After an alert with "Fail" or "Retry" in the table, the handshake has failed | Client | Yes | `an_alert_ends_a_handshake_at_once`, `an_alert_ends_a_handshake_of_the_device_at_once`, `an_alert_fails_a_handshake_as_the_table_says`, `lwm2m-tokio::an_alert_ends_only_the_handshakes_that_the_text_ends`, `lwm2m-embassy::an_alert_ends_only_the_handshakes_that_the_text_ends`. Also one that is not encrypted, as those in a handshake are, and that anyone can forge. The application [can have that otherwise](../CONFORMANCE.md#what-the-application-can-have-otherwise) |
| 5.2.9-2 | – | After "Fail" the client cannot recover by itself, and after "Retry" the next attempt may succeed | Client | Yes | `the_alerts_are_told_apart_as_the_table_has_them`, `an_alert_about_the_credentials_makes_the_device_bootstrap_at_once_and_the_attempts_go_on`, `after_an_alert_that_can_pass_the_attempts_are_as_after_any_failure`. It bootstraps after the first, and goes on trying all the same. One with "Ignore" is as one with "Retry" |
| 5.2.9-3 | – | In both cases it does what the resources of the Server object say about failures | Client | Partly | `an_alert_of_a_server_that_wants_no_bootstrap_does_not_bring_one_forward`, `after_an_alert_that_can_pass_the_attempts_are_as_after_any_failure`, `the_retry_resources_say_when_a_server_has_failed`. By default a sequence of attempts begins again after a day also where they want no other, and the delay before the first registration counts at each start: see E.2-18 and E.2-21 on the page of [the objects](core-objects.md) |

## 5.3 Lower- or Higher-Layer Security with the "NoSec" mode

| Rule | 1.0.2 | What it says | For | Have | Shown by |
|---|---|---|---|---|---|
| 5.3-1 | – | Without the security of LwM2M there is another | All | Does not apply | Who deploys it sees to that. 1.0.2 (7.1.10) only recommends it |
| 5.3-2 | 7.1.10 | A server compares the name of a client with what the network has authenticated | All | Partly | `a_name_from_an_address_it_may_not_come_from_is_refused`, `a_device_is_bootstrapped_only_from_an_address_of_its_name`, `a_client_registers_only_under_a_name_that_may_come_from_its_address`. The application says which names may come from which addresses, or that [any may](../CONFORMANCE.md#security-111-in-transport-only-1). 1.0.2 allows for that where the network authenticates nobody |

## 5.4 SMS Channel Security

| Rule | 1.0.2 | What it says | For | Have | Shown by |
|---|---|---|---|---|---|
| 5.4-1 | 7.2 | What holds for CoAP over SMS | All | Does not apply | No SMS |

## 5.5 OSCORE-based Security

| Rule | 1.0.2 | What it says | For | Have | Shown by |
|---|---|---|---|---|---|
| 5.5-1 | – | What holds for OSCORE | All | Does not apply | It is optional, and not there. An account that wants it [is refused](core-objects.md#e1-security) |

## 5.7 Freshness

| Rule | 1.0.2 | What it says | For | Have | Shown by |
|---|---|---|---|---|---|
| 5.7-1 | – | A client and a server can verify that certain operations are fresh | All | Yes | `what_changes_something_is_done_only_with_an_echo_option_when_that_is_turned_on`, `what_a_bootstrap_server_changes_is_done_only_with_an_echo_option_when_that_is_turned_on`, `what_a_client_asks_is_done_only_with_an_echo_option_when_that_is_turned_on`, `a_bootstrap_request_counts_only_with_an_echo_option_when_that_is_turned_on`, `a_value_counts_as_long_as_it_was_set_and_on_its_connection`, `a_value_counts_for_its_time_and_only_from_the_address_it_was_sent_to`. With the Echo option, once the application [turns it on](../CONFORMANCE.md#where-we-differ-on-purpose) |

## 6.1 Features

| Rule | 1.0.2 | What it says | For | Have | Shown by |
|---|---|---|---|---|---|
| 6.1-1 | 8.1 | Client and server have CoAP | Both | Yes | `our_client_registers_with_leshan_over_ipv4`, `leshans_client_registers_with_us_over_ipv4`. Rule by rule on the page of [RFC 7252](rfc7252.md) |
| 6.1-2 | – | CoAP over TCP and TLS should be there for networks that UDP does not get through | All | No | There is only UDP |
| 6.1-3 | 8.1 | They have Observe | Both | Yes | `leshan_observes_our_client_in_each_format`, `we_observe_leshans_client`. Rule by rule on the page of [RFC 7641](rfc7641.md) |
| 6.1-4 | 8.1 | A server has block-wise transfers, and so has a client with the Firmware Update object | Both | Yes | `leshan_pushes_a_package_of_several_hundred_kib_and_has_it_installed`, `large_values_are_read_and_written_in_blocks`. Rule by rule on the page of [RFC 7959](rfc7959.md) |

## 6.2 Firewall Traversal

| Rule | 1.0.2 | What it says | For | Have | Shown by |
|---|---|---|---|---|---|
| 6.2-1 | 8.2.1 | What a firewall lets through, and for how long | All | Does not apply | Who runs the network sees to that. 1.0.2 only has that it should |

## 6.4 URI Identifier & Operation Mapping

| Rule | 1.0.2 | What it says | For | Have | Shown by |
|---|---|---|---|---|---|
| 6.4-1 | 8.2 | A request is confirmable. A Notify, and an Execute, may be otherwise | All | Yes | `each_operation_is_sent_and_answered_as_the_specification_has_it`, `it_registers_and_updates_at_the_location_it_is_given`, `values_are_sent_and_the_server_takes_them`, `a_device_from_the_factory_gets_a_server_to_register_with`, `a_client_is_configured_in_order_and_each_step_waits_for_the_one_before`. An Execute is confirmable too. 1.0.2 has that for each operation but Notify |
| 6.4-2 | 8.2 | The path is in Uri-Path options, and each parameter in a Uri-Query option | All | Yes | `it_registers_and_updates_at_the_location_it_is_given`, `each_operation_is_sent_and_answered_as_the_specification_has_it` |
| 6.4.1-1 | 8.2.2 | The link of an alternate path has the type `oma.lwm2m`, and no segment of it is a number | Both | Yes | `malformed_text_is_an_error`, `objects_are_found_under_an_alternate_path` |
| 6.4.1-2 | 8.2.2 | A server puts the alternate path before each path | Server | Yes | `the_alternate_path_is_before_every_path_and_not_in_the_answer` |
| 6.4.1-3 | 8.2.2 | A client has its objects there | Client | Yes | `everything_is_under_the_alternate_path` |
| 6.4.1-4 | 8.2.2 | In a bootstrap the paths are without it | All | Yes | `a_client_is_configured_in_order_and_each_step_waits_for_the_one_before`, `a_device_from_the_factory_gets_a_server_to_register_with`. A bootstrap server does not know of it, and our client takes the paths as they are |
| 6.4.2-1 | 8.2.3 | A Bootstrap-Request is a POST to `/bs`, with the name as `ep` and the preferred format as `pct` | All | Yes | `the_parameters_are_written_as_each_version_has_them`, `a_device_from_the_factory_gets_a_server_to_register_with`, `a_request_that_is_not_accepted_is_refused_with_its_code`. 1.0.2 has no `pct` |
| 6.4.2-2 | 8.2.3 | When all is sent, the bootstrap server sends a Bootstrap-Finish: a POST to `/bs` without a payload | Bootstrap server | Yes | `a_client_is_configured_in_order_and_each_step_waits_for_the_one_before` |
| 6.4.2-3 | 8.2.3 | A client writes what is in a Bootstrap-Write whatever is there, and whatever the rights are | Client | Partly | `a_resource_is_written_where_it_is_and_where_it_is_not`, `several_instances_are_written_at_once_and_each_is_replaced`. Not [what only the device can say](../CONFORMANCE.md#where-we-differ-on-purpose) |
| 6.4.2-4 | 8.2.3 | Each operation of a bootstrap has the method, the path and the codes of the table | All | Yes | `leshans_client_is_configured_by_us_and_registers_with_us`, `our_client_is_configured_by_leshan_and_registers_with_leshan`, `a_bootstrap_server_writes_and_reads_access_rights`, `a_write_that_cannot_be_done_is_refused_and_leaves_no_trace`, `a_delete_of_one_thing_is_refused_when_it_cannot_be_done`, `a_configuration_that_is_not_consistent_can_be_corrected`. 1.0.2 has no Bootstrap-Read. For what else can be read see 6.4.2-5, and for other codes 6.7-2 |
| 6.4.2-5 | – | A Bootstrap-Read is of the Access Control object only, and an error for any other | All | Partly | `only_the_server_and_the_access_control_objects_can_be_read`, `what_cannot_be_asked_is_an_error`. The Server object can be read too. Core 6.1.7.4 has both, and that is [what we follow](../CONFORMANCE.md#questions-of-reading) |
| 6.4.3-1 | 8.2.4 | A Register is a POST to `/rd`, with its parameters in the query, and the objects and instances in the payload | Both | Yes | `it_registers_and_updates_at_the_location_it_is_given`, `what_leshan_sends_registers` |
| 6.4.3-2 | 8.2.4 | The server answers with a location under `/rd` | Server | Yes | `a_registration_is_found_by_name_by_id_and_by_address`, `a_client_stays_registered_until_it_deregisters` |
| 6.4.3-3 | 8.2.4 | An Update is a POST to that location, and a De-register a DELETE | Both | Yes | `it_registers_and_updates_at_the_location_it_is_given`, `a_client_registers_updates_and_deregisters`, `a_client_stays_registered_until_it_deregisters`, `a_request_that_is_not_understood_is_refused` |
| 6.4.3-4 | 8.2.4 | A client registers again in a new security context | Client | Yes | Also when it resumes the session, as the keys are new then. `a_client_that_reconnects_registers_in_a_new_session`, `a_device_with_a_new_address_registers_again_in_a_new_session`, `a_client_replaces_a_session_that_has_sent_as_much_as_its_key_is_good_for` |
| 6.4.3-5 | 8.2.4 | Without one, it registers again when its address changes | Client | Yes | `a_device_with_a_new_address_registers_again`, and on Embassy `a_new_address_registers_again`. It notices within 30 seconds by default, or when it next sends. An address that a NAT gives it, it cannot see |
| 6.4.3-6 | 8.2.4 | The answers have the codes of the table | Server | Yes | `a_wrong_register_is_refused`, `who_may_register_is_decided_by_the_access`, `an_update_after_the_end_is_too_late_even_before_the_timeout_is_handled`. For other codes see 6.7-2 |
| 6.4.3-7 | 8.2.4 | The number for SMS (`sms`) is an MSISDN, without a `+` before it | All | Yes | `a_register_is_written_as_each_version_has_it`, `a_number_for_sms_is_sent_without_a_plus_and_received_as_it_comes`. A client does not send one with a `+`. A server [takes it](../CONFORMANCE.md#questions-of-reading). There is no SMS |
| 6.4.4-1 | 8.2.5 | A path is that of an object, an instance, a resource or a resource instance. An object with one instance has it at 0 | Both | Yes | `each_kind_reads_back_as_it_is_printed`, `nothing_is_allowed_at_a_path_that_breaks_the_rules`, `a_create_that_is_wrong_creates_nothing`. 1.0.2 has no path for a resource instance |
| 6.4.4-2 | – | A path that breaks the rules gets 4.05 | Client | Yes | `nothing_is_allowed_at_a_path_that_breaks_the_rules` |
| 6.4.4-3 | 8.2.5 | Each operation has the method, the path and the formats of the table | Both | Yes | `each_operation_is_sent_and_answered_as_the_specification_has_it`, `values_of_several_objects_are_read_at_once`, `values_of_several_objects_are_written_at_once`, `leshan_reads_and_writes_at_several_paths_in_one_request`. 1.0.2 has no composite operations |
| 6.4.4-4 | 8.2.5 | A Read in a format that the client does not have gets 4.06 | Client | Yes | `a_format_that_does_not_fit_is_not_acceptable` |
| 6.4.4-5 | 8.2.5 | A Read of an object without instances gets 2.05, and the payload may be empty | Both | Yes | `an_instance_and_an_object_are_read_without_what_cannot_be_read`, `an_answer_without_a_payload_has_no_values`, `tlv_says_what_is_empty`. It is empty in each format that can hold several values: TLV, SenML, where a list has [at least one](rfc8428.md#3-terminology), and the JSON of 1.0 (`a_client_of_1_0_lists_its_json_and_answers_in_it`). A server takes it in each, and without a format. In plain text or opaque it is one value that is empty |
| 6.4.4-6 | 8.2.5 | A PUT replaces, and a POST to an instance is a partial update | Both | Yes | `an_instance_is_replaced_or_updated`, `each_operation_is_sent_and_answered_as_the_specification_has_it` |
| 6.4.4-7 | 8.2.5 | A Write and a Create say their format | Both | Yes | `a_write_that_is_wrong_changes_nothing`, `each_operation_is_sent_and_answered_as_the_specification_has_it`. Without one a Write gets 4.00, and a Create [4.05](../CONFORMANCE.md#questions-of-reading) |
| 6.4.4-8 | 8.2.5 | For a POST to an instance and for a Create that is TLV or SenML | Both | Yes | `what_cannot_be_sent_is_refused_at_once`, `a_create_that_is_wrong_creates_nothing`, `each_operation_is_sent_and_answered_as_the_specification_has_it`. 1.0.2 has its JSON, and not SenML |
| 6.4.4-9 | 8.2.5 | A Write in a format that the client does not have gets 4.15 | Client | Yes | `a_write_that_is_wrong_changes_nothing` |
| 6.4.4-10 | 8.2.5 | One on a resource with instances that the server has no right to gets 4.01 | Client | Yes | `each_operation_on_an_instance_takes_its_right_and_no_other` |
| 6.4.4-11 | 8.2.5 | The arguments of an Execute in plain text have the syntax of the text | Both | Yes | `a_resource_is_executed_with_its_arguments`, `anything_but_arguments_is_refused`, `what_cannot_be_sent_is_refused_at_once` |
| 6.4.4-12 | 8.2.5 | When a Create has no ID, the client chooses one, and gives it with the 2.01 | Client | Yes | `an_instance_is_created_and_the_server_told_of_it`. When the server chose it, the answer does not have it |
| 6.4.4-13 | – | Attributes in one Write-Attributes that do not fit together get 4.00 | Client | Yes | `attributes_are_kept_where_they_are_written_and_discovered`, `what_does_not_fit_together_is_refused`. In 1.0.2 (8.2.5) they only should |
| 6.4.4-14 | 8.2.5 | An attribute without a value is unset at that level, and the one of the next level counts again | Both | Yes | `the_nearest_level_sets_an_attribute_and_the_server_object_the_rest`, `attributes_are_kept_where_they_are_written_and_discovered`, `a_change_sets_unsets_or_keeps_each_attribute`, `new_attributes_count_for_the_value_as_it_is`, `a_query_reads_back_as_it_is_written` |
| 6.4.4-15 | – | When a value is notified in the examples | Client | Partly | `thresholds_and_steps_decide_what_is_a_change`. Also when it goes back over `gt` or `lt`, which two of the examples leave out, [as Core 5.1.2 and the examples of 1.0.2 (8.2.5) have it](../CONFORMANCE.md#where-we-differ-on-purpose) |
| 6.4.4-16 | 8.2.5 | The answers have the codes of the table | Client | Yes | `what_is_not_there_or_cannot_be_read_says_so`, `a_write_that_is_wrong_changes_nothing`, `a_create_that_is_wrong_creates_nothing`, `an_instance_is_deleted_and_the_server_told_of_it`, `a_resource_is_executed_with_its_arguments`, `each_operation_on_an_instance_takes_its_right_and_no_other`. For a Write and a Create in a format that the client does not have, this table has 4.06, and the text above it and 6.7 have 4.15, which it gets. For other codes see 6.7-2 |
| 6.4.5-1 | 8.2.6 | An Observe is a GET with the Observe option 0, and an Observe-Composite a FETCH with it | Both | Yes | `a_device_is_observed_until_the_application_stops`, `several_paths_are_observed_with_one_request_until_the_application_stops`, `leshan_observes_our_client_in_each_format`. 1.0.2 has no Observe-Composite |
| 6.4.5-2 | 8.2.6 | A notification has the token of the request | Both | Yes | `a_change_is_notified_with_the_token_and_the_next_number`, `each_notification_of_what_is_not_observed_any_more_is_rejected` |
| 6.4.5-3 | 8.2.6 | A Reset to a notification ends the observation, whether the notification was confirmable or not | Client | Yes | `a_reset_ends_an_observation`, `leshan_forgets_an_observation_and_rejects_the_next_notification` |
| 6.4.5-4 | 8.2.6 | So does a request like the first with the Observe option 1, and its answer does not have the option | Both | Yes | `a_get_with_the_token_cancels`, `a_composite_observation_is_cancelled_with_its_token`, `a_cancellation_has_the_options_of_the_request_that_observes` |
| 6.4.5-5 | – | A Send is a POST to `/dp`, in SenML, and says its format | Both | Yes | `values_are_sent_and_the_server_takes_them`, `a_send_that_is_wrong_is_refused`, `leshans_client_sends_us_values` |
| 6.4.5-6 | 8.2.6 | The answers have the codes of the table | Both | Yes | `what_cannot_be_read_cannot_be_observed`, `a_send_that_is_wrong_is_refused`. For other codes see 6.7-2 |

## 6.5 Queue Mode Operation

| Rule | 1.0.2 | What it says | For | Have | Shown by |
|---|---|---|---|---|---|
| 6.5-1 | 8.3 | A server has Queue Mode: it sends a device that sleeps nothing until it hears from it | Server | Yes | `requests_wait_for_a_device_that_sleeps_and_go_in_order`, `requests_wait_for_leshans_client_in_queue_mode` |
| 6.5-2 | 8.3 | A client says in its registration that it has it | Client | Yes | `leshan_waits_for_our_client_in_queue_mode`, `a_register_is_written_as_each_version_has_it`. In 1.0.2 with a `Q` in the binding |
| 6.5-3 | 8.3 | It says that it is awake with an Update that is confirmable | Client | Yes | `it_sends_an_update_before_its_first_notification_or_send_after_it_was_away`, `it_may_sleep_some_time_after_the_last_message_until_the_next_update`, `it_wakes_to_notify`, `it_registers_again_when_the_update_after_it_was_away_is_refused`. It takes it that it was away when there was no message for `awake_time`, 93 seconds by default, as it is not told whether the device did sleep |
| 6.5-4 | 8.3 | A server that gets no answer sends a request again as CoAP has it, and then tells the application | Server | Yes | `a_device_that_does_not_acknowledge_is_asleep`, `requests_to_a_device_that_is_gone_all_end`. While the time of the request lasts, it waits for the device to wake again, and the application hears of it at the end |
| 6.5-5 | 8.3 | The next request waits for the response to the one before | Server | Yes | `a_request_waits_for_the_answer_to_the_one_before_it`. How long when it never comes is a [question of reading](../CONFORMANCE.md#questions-of-reading) |
| 6.5-6 | 8.3 | A device that wakes with another address makes a new handshake | Client | Yes | `a_device_with_a_new_address_registers_again_in_a_new_session` |
| 6.5-7 | 8.3 | It should resume the session then | All | Yes | `a_client_goes_on_with_its_last_session_and_is_still_who_it_was`, `a_connector_goes_on_with_the_session_of_its_last_connection`, `a_new_address_has_a_new_session_and_the_same_one_does_not`, `an_endpoint_with_a_new_address_has_new_sessions`, `it_goes_on_with_its_session_whichever_datagram_is_lost_repeated_or_late`, `leshan_goes_on_with_the_sessions_of_our_client`, `we_go_on_with_the_sessions_of_leshans_clients`. The server asks again who may come in (`whoever_may_not_come_in_any_more_does_not_with_an_earlier_session`). It is not so after a restart, nor for a session that the server has started. On Tokio `without_resumption` and `max_kept_sessions` turn it off |

## 6.6 SMS Registration Update Trigger Mechanism

| Rule | 1.0.2 | What it says | For | Have | Shown by |
|---|---|---|---|---|---|
| 6.6-1 | 8.4 | How a server has a device update its registration over SMS | All | Does not apply | No SMS |

## 6.7 Response Codes

| Rule | 1.0.2 | What it says | For | Have | Shown by |
|---|---|---|---|---|---|
| 6.7-1 | 8.5 | Each operation has the codes of the tables, for the reasons that they give | All | Partly | `a_wrong_register_is_refused`, `a_request_that_is_not_accepted_is_refused_with_its_code`, `a_create_that_is_wrong_creates_nothing`, `a_write_that_is_wrong_changes_nothing`, `a_send_that_is_wrong_is_refused`, `what_is_not_there_or_cannot_be_read_says_so`. A Register with a parameter that the server does not know is not refused, [on purpose](../CONFORMANCE.md#where-we-differ-on-purpose) |
| 6.7-2 | 8.5 | There are no others | All | Partly | The same tests. These are of CoAP, and in no table, or not for each operation that can get them: 4.02 for an option that has to be understood, 4.01 with an Echo option, 4.08 and 4.13 for blocks and sizes, 4.15 for a Register, an Update or a Send in a format that is not for it, 4.03 for a Bootstrap-Request that is not accepted, 4.01, 4.04 or 4.06 for a last notification, when the value cannot be read any more, and 5.03 for what cannot be done now (`a_request_that_is_not_accepted_is_refused_with_its_code`, `a_server_is_not_notified_of_what_it_may_not_read_any_more`, `a_deleted_instance_ends_its_observations`, `a_value_that_the_format_cannot_hold_ends_the_observation`, `an_option_that_has_to_be_understood_and_is_not_refuses_the_request`, `an_object_does_not_begin_what_the_client_cannot_wait_for`) |
| 6.7-3 | 8.5 | What a client cannot do, for a reason that has no code, gets 5.00 | Client | Yes | `a_value_that_is_not_of_its_type_is_an_error_of_the_client` |

## 6.8 CoAP Transport Bindings

| Rule | 1.0.2 | What it says | For | Have | Shown by |
|---|---|---|---|---|---|
| 6.8-1 | 8.6 | Client and server have the UDP binding | Both | Yes | `our_client_registers_with_leshan_over_ipv4`, `our_client_registers_with_leshan_over_ipv6`, `leshans_client_registers_with_us_over_ipv4`, `leshans_client_registers_with_us_over_ipv6` |
| 6.8-2 | 8.6 | A server should have the SMS binding | Server | No | No SMS |
| 6.8.1-1 | 8.6.1 | `coap` has the port 5683 when none is given, and `coaps` 5684 | Client | Yes | `the_port_of_a_uri_may_be_left_out`, `an_account_with_a_key_is_supported_when_its_uri_is_secure`, and on Embassy `a_uri_says_where_a_server_is`. 1.0.2 has the first of the two |
| 6.8.2-1 | – | What holds for TCP and TLS | All | Does not apply | It is optional, and not there |
| 6.8.3-1 | 8.6.2 | What holds for SMS | All | Does not apply | No SMS. The parameter `sms` is there: see 6.4.3-7 |
| 6.8.4-1 | – | What holds for LoRaWAN, with appendix C | All | Does not apply | It is optional, and not there |
| 6.8.5-1 | – | What holds for the cellular network without IP, with appendix D | All | Does not apply | The same |
