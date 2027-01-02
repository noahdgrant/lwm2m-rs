# OMA test cases

The test cases of OMA SpecWorks for LwM2M, by their numbers, in the two versions of its Enabler Test Specification for interoperability:

- 1.0.2, OMA-ETS-LightweightM2M-V1_0_2-20180815-A
- 1.1, OMA-ETS-LightweightM2M_INT-V1_1-20190912-D. **This one is a draft**, which has never been approved. Some cases in it have no steps, and some contradict the specification.

[CONFORMANCE.md](../CONFORMANCE.md#rules-of-the-text) has the totals, and says how to read this. To run our tests of these cases is not to pass the OMA's: nobody but us has looked at them. `scripts/conformance.sh --interop "OMA test cases, section int-101"` runs those of one case.

What a case checks is in our own words here. For the steps see the documents, which [OMA SpecWorks](https://omaspecworks.org) has.

- `int-101` stands for LightweightM2M-1.0-int-101 and LightweightM2M-1.1-int-101. The steps of the two are the same, but what they expect is not always: the version of LwM2M in 0 to 2 and 101, the binding in 215, 220 and 551, and the version of the object in 1204 and 1900. Only the 1.1 document has 4 to 9, 105 to 109, 211, 212, 221 to 237, 256, 257, 261, 280, 281, 304 to 311, 404 and 405.
- **Yes**: the tests go through all steps, and check all that the case does. **Partly** is mostly a case that contradicts the specification. Then we go by the specification, and the row names the section. **Does not apply**: the case is about something optional that we do not have, or has no steps.
- Our client has each case with Leshan's server and with ours, and our server with Leshan's client too where that has what it takes. A row says where that is not so. The names say who asks whom: `leshan_reads_our_client_as_in_the_oma_cases`, `we_read_our_client_as_in_the_oma_cases`, `we_read_leshans_client_as_in_the_oma_cases`. One test goes through several cases.
- Each test of our client runs it once as a client of 1.0 and once as one of 1.1, where the case is in both documents. What only 1.1 has, such as SenML, is for the second alone. Leshan's client is one of 1.1 only.
- Some cases have a Discover without the `dim` of a resource with several instances, or without the `uri` of an account. Ours has the `dim`, and in 1.1 the `uri`, as the specification says (Core 1.1.1, sections 5.1.2 and 6.1.7.3).
- The cases have a device over DTLS with a pre-shared key. Ours go over plain UDP, but for 1, 2 and 401 to 403: the requests are the same.
- The periods of the cases are 2 to 3600 seconds, and those of our tests 1 to 3. Whether a notification comes exactly in its period is in the tests of `lwm2m-client`, which have a time of their own.
- The objects 10 to 13, 16, 19 and 20 are not in this library. They are made in the tests, as an application would. Some resources of 10 and 20 have another number, type or operation in the cases than in the registry of the OMA: in 10 the parameters 8 and 9 are opaque there, and the power saving modes are 12 and 13. In 20 the resource 4011 is executed there, and not written. The tests go by the cases, and so without Leshan, which goes by the registry.

## Bootstrap

| Rule | What it says | For | Have | Shown by |
|---|---|---|---|---|
| int-0 | A client without a server asks the bootstrap server, and gets the accounts of both objects. A Discover shows them, and after the Finish the client registers | All | Yes | `we_bootstrap_our_client_and_leshans_as_in_oma_case_0`. Leshan's client names LwM2M 1.0 in that Discover, though it is one of 1.1, also in 1 and 2 |
| int-1 | The same over DTLS, with pre-shared keys for both servers | All | Yes | `we_bootstrap_our_client_and_leshans_with_keys_as_in_oma_case_1` |
| int-2 | The same with a certificate for the server | All | Yes | `we_bootstrap_our_client_and_leshans_with_certificates_as_in_oma_case_2` |
| int-3 | The accounts come from a smartcard | Client | Does not apply | A device has no smartcard for us. An application that reads one puts the accounts in the objects before it starts |
| int-4 | The bootstrap server reads the Server object, deletes what it has written, sees that only its own account is left, and writes the account again | All | Yes | `we_delete_what_our_client_and_leshans_were_given_as_in_oma_case_4` |
| int-5 | A server has the client bootstrap with an Execute of `/1/x/9` | All | Yes | `our_server_has_our_client_bootstrap_as_in_oma_case_5`, `leshans_client_bootstraps_again_when_we_say_so` |
| int-6 | A client first takes what it has from the factory and registers with that. Only without a server that answers does it ask the bootstrap server, which can also begin by itself | Client | Yes | `our_client_bootstraps_only_when_its_server_is_not_there_as_in_oma_cases_6_and_7`, `we_bootstrap_our_client_and_leshans_as_in_oma_case_0`, `a_server_starts_with_a_device_that_did_not_ask`, `a_device_with_no_account_of_a_bootstrap_server_cannot_bootstrap`. What a smartcard holds comes first only in a device that has one |
| int-7 | The server of an account from the factory is not there, so the client bootstraps and registers with the one it is given | All | Yes | `our_client_bootstraps_only_when_its_server_is_not_there_as_in_oma_cases_6_and_7` |
| int-8 | The bootstrap server writes the accounts and an access right, and reads the Server and Access Control objects | All | Yes | `we_read_the_accounts_and_rights_of_our_client_as_in_oma_case_8`. With our two sides: Leshan's client has no Access Control, and its bootstrap server reads nothing. The case calls 2.04 by the name of 2.01 |
| int-9 | A client that was only given one optional resource of an account refuses the Finish with 4.06 | All | Yes | `our_client_refuses_a_part_of_an_account_as_in_oma_case_9`. With our two sides: Leshan's client takes that |

## Registration

| Rule | What it says | For | Have | Shown by |
|---|---|---|---|---|
| int-101 | A Register has the name, the lifetime, the version and the objects, without the Security object | Both | Yes | `leshan_manages_the_registration_of_our_client_as_in_the_oma_cases`, `we_manage_the_registration_of_our_client_as_in_the_oma_cases`, `we_manage_the_registration_of_leshans_client_as_in_the_oma_cases`, `a_register_is_written_as_each_version_has_it`, `security_objects_are_not_listed`. Only the 1.1 document names the version 1.1, and the OSCORE object beside the Security object. Our client has both objects in the test, and lists neither |
| int-102 | A server writes a lifetime of 20 seconds, and an Update with that follows. Then there is an Update in time, or the registration ends | Both | Yes | `leshan_manages_the_registration_of_our_client_as_in_the_oma_cases`, `we_manage_the_registration_of_our_client_as_in_the_oma_cases`, `we_manage_the_registration_of_leshans_client_as_in_the_oma_cases`, `an_update_is_sent_before_the_lifetime_ends`, `a_registration_ends_with_its_lifetime` |
| int-103 | A server executes Disable, and the client deregisters | Both | Yes | `leshan_manages_the_registration_of_our_client_as_in_the_oma_cases`, `we_manage_the_registration_of_our_client_as_in_the_oma_cases`. Leshan's client has no Disable. Ours registers again after the Disable Timeout |
| int-104 | An Execute of `/1/0/8` has an Update follow, and the registration lasts longer than the first lifetime | Both | Yes | `leshan_manages_the_registration_of_our_client_as_in_the_oma_cases`, `we_manage_the_registration_of_our_client_as_in_the_oma_cases`, `we_manage_the_registration_of_leshans_client_as_in_the_oma_cases`, `the_server_triggers_an_update`, `an_update_begins_the_lifetime_anew` |
| int-105 | A server that has forgotten a client answers its Update with 4.04, and the client registers in full | Both | Yes | `our_client_registers_again_with_our_server_that_has_forgotten_it`, `leshans_client_registers_again_when_we_have_forgotten_it`. Leshan's server cannot forget a client |
| int-106 | A client registers over TCP | Both | Does not apply | We have no TCP, which is optional |
| int-107 | An Update follows at once when the lifetime is written, and the next one comes within it | Both | Yes | `leshan_manages_the_registration_of_our_client_as_in_the_oma_cases`, `we_manage_the_registration_of_our_client_as_in_the_oma_cases`, `we_manage_the_registration_of_leshans_client_as_in_the_oma_cases`, `an_update_is_sent_before_the_lifetime_ends` |
| int-108 | A client registers in Queue Mode | Both | Yes | `our_server_keeps_a_read_until_our_client_in_queue_mode_is_awake`, `leshan_waits_for_our_client_in_queue_mode`, `requests_wait_for_leshans_client_in_queue_mode`, `a_register_is_written_as_each_version_has_it` |
| int-109 | In Queue Mode a server writes the lifetime. Once the client sleeps, a Read waits for its next Update | Both | Yes | `our_server_keeps_a_read_until_our_client_in_queue_mode_is_awake`, `leshan_waits_for_our_client_in_queue_mode`, `requests_wait_for_leshans_client_in_queue_mode`, `a_request_waits_for_a_device_that_sleeps` |

## Device management

| Rule | What it says | For | Have | Shown by |
|---|---|---|---|---|
| int-201 | Reads of `/3/0/0`, `/3/0/1` and `/3/0/2` in plain text | Both | Yes | `leshan_reads_our_client_as_in_the_oma_cases`, `we_read_our_client_as_in_the_oma_cases`, `we_read_leshans_client_as_in_the_oma_cases` |
| int-202 | Reads in the opaque format | Both | Does not apply | `leshan_takes_and_gives_a_value_of_each_type_in_each_format`. The case has no steps yet. This test is about the same |
| int-203 | A Read of `/3/0` in TLV | Both | Yes | `leshan_reads_our_client_as_in_the_oma_cases`, `we_read_our_client_as_in_the_oma_cases`, `we_read_leshans_client_as_in_the_oma_cases` |
| int-204 | The same in the JSON of LwM2M 1.0 (11543) | Both | Partly | `leshan_reads_our_client_as_in_the_oma_cases`, `we_read_our_client_as_in_the_oma_cases`. Yes with a client of 1.0. The 1.1 document asks it of a client of 1.1 too, which MUST NOT have this format (Core 1.1.1, section 7.4.5), and ours has not |
| int-205 | Each of `/1/0/2`, `/1/0/3` and `/1/0/5` is written in plain text and read, and then written back | Both | Yes | `leshan_writes_to_our_client_as_in_the_oma_cases`, `we_write_to_our_client_as_in_the_oma_cases`, `we_write_to_leshans_client_as_in_the_oma_cases`. Leshan's client has no Disable Timeout |
| int-210 | Writes in the opaque format | Both | Does not apply | `leshan_takes_and_gives_a_value_of_each_type_in_each_format`. The case has no steps yet. This test is about the same |
| int-211 | Reads of `/1/0/0`, `/1/0/6` and `/1/0/7` in CBOR | Both | Yes | `leshan_reads_our_client_as_in_the_oma_cases`, `we_read_our_client_as_in_the_oma_cases`, `we_read_leshans_client_as_in_the_oma_cases` |
| int-212 | Writes of `/1/0/2`, `/1/0/3` and `/1/0/6` in CBOR, which are then read | Both | Yes | `leshan_writes_to_our_client_as_in_the_oma_cases`, `we_write_to_our_client_as_in_the_oma_cases`, `we_write_to_leshans_client_as_in_the_oma_cases` |
| int-215 | A partial update of `/1/0` in TLV with five values, a Read, and a Write of the values from before | Both | Yes | `leshan_writes_to_our_client_as_in_the_oma_cases`, `we_write_to_our_client_as_in_the_oma_cases`, `we_write_to_leshans_client_as_in_the_oma_cases`. The binding is `UQ` in the 1.0 document, which the client of 1.0 gets, and `U` in the other |
| int-220 | The same in the JSON of LwM2M 1.0 | Both | Partly | `leshan_writes_to_our_client_as_in_the_oma_cases`, `we_write_to_our_client_as_in_the_oma_cases`. Yes with a client of 1.0. As in 204, one of 1.1 must not have this format |
| int-221 | A Read, a Write and a Write-Attributes of the Security object each get 4.01 | Both | Yes | `leshan_writes_to_our_client_as_in_the_oma_cases`, `we_write_to_our_client_as_in_the_oma_cases`. Leshan's client has another code |
| int-222 | Reads of the objects 1 and 3 | Both | Yes | `leshan_reads_our_client_as_in_the_oma_cases`, `we_read_our_client_as_in_the_oma_cases`, `we_read_leshans_client_as_in_the_oma_cases` |
| int-223 | Reads of `/1/x` and `/3/0` | Both | Yes | `leshan_reads_our_client_as_in_the_oma_cases`, `we_read_our_client_as_in_the_oma_cases`, `we_read_leshans_client_as_in_the_oma_cases` |
| int-224 | Reads of `/1/x/0`, `/1/x/1`, `/1/x/6`, `/1/x/7` and `/3/0/16` | Both | Yes | `leshan_reads_our_client_as_in_the_oma_cases`, `we_read_our_client_as_in_the_oma_cases`, `we_read_leshans_client_as_in_the_oma_cases` |
| int-225 | A Read of an instance of `/3/0/11` | Both | Yes | `leshan_reads_our_client_as_in_the_oma_cases`, `we_read_our_client_as_in_the_oma_cases`, `we_read_leshans_client_as_in_the_oma_cases` |
| int-226 | A partial update of `/1/x`, and an Update with the new lifetime | Both | Yes | `leshan_writes_to_our_client_as_in_the_oma_cases`, `we_write_to_our_client_as_in_the_oma_cases`, `we_write_to_leshans_client_as_in_the_oma_cases` |
| int-227 | A Write of `/1/x/1`, and an Update with the new lifetime | Both | Yes | `leshan_writes_to_our_client_as_in_the_oma_cases`, `we_write_to_our_client_as_in_the_oma_cases`, `we_write_to_leshans_client_as_in_the_oma_cases` |
| int-228 | A Write of one instance of `/16/x/0` leaves the others | Both | Yes | `leshan_writes_to_our_client_as_in_the_oma_cases`, `we_write_to_our_client_as_in_the_oma_cases`, `a_post_of_a_value_with_its_format_is_a_write`. The case writes it with a POST. Both servers have a PUT for that, and the last of these tests a POST |
| int-229 | A Read-Composite of `/3`, `/1/x`, `/1/x/1` and `/3/0/11/0` | Both | Yes | `leshan_reads_our_client_as_in_the_oma_cases`, `we_read_our_client_as_in_the_oma_cases`, `we_read_leshans_client_as_in_the_oma_cases`. These four at once are asked for by our server with our client. Leshan's does not take paths that are in each other, and has them in two requests |
| int-230 | A Write-Composite of two values of `/1/x` and four of `/16/0/0`, and the Update that follows | Both | Yes | `leshan_writes_to_our_client_as_in_the_oma_cases`, `we_write_to_our_client_as_in_the_oma_cases`, `we_write_to_leshans_client_as_in_the_oma_cases`. Leshan's client has no object 16, and is given a value of `/3/0` |
| int-231 | Reads of an object, an instance, a resource and an instance of a resource in SenML JSON | Both | Yes | `leshan_reads_our_client_as_in_the_oma_cases`, `we_read_our_client_as_in_the_oma_cases`, `we_read_leshans_client_as_in_the_oma_cases` |
| int-232 | The same in SenML CBOR | Both | Yes | `leshan_reads_our_client_as_in_the_oma_cases`, `we_read_our_client_as_in_the_oma_cases`, `we_read_leshans_client_as_in_the_oma_cases` |
| int-233 | Writes of an instance, a resource and an instance of a resource in SenML CBOR, which are then read | Both | Yes | `leshan_writes_to_our_client_as_in_the_oma_cases`, `we_write_to_our_client_as_in_the_oma_cases`, `we_write_to_leshans_client_as_in_the_oma_cases` |
| int-234 | The same in SenML JSON | Both | Yes | `leshan_writes_to_our_client_as_in_the_oma_cases`, `we_write_to_our_client_as_in_the_oma_cases`, `we_write_to_leshans_client_as_in_the_oma_cases` |
| int-235 | A Read-Composite of everything leaves out the objects 0 and 21 | Both | Yes | `we_read_our_client_as_in_the_oma_cases`, `a_composite_read_goes_by_the_right_to_each_instance`. With our two sides. The device of the test has both objects |
| int-236 | A Read-Composite where some of the paths are not there has the values of the others | Both | Yes | `leshan_reads_our_client_as_in_the_oma_cases`, `we_read_our_client_as_in_the_oma_cases`, `we_read_leshans_client_as_in_the_oma_cases` |
| int-237 | Reads without an Accept option get SenML | Both | Yes | `leshan_reads_our_client_as_in_the_oma_cases`, `we_read_our_client_as_in_the_oma_cases`, `we_read_leshans_client_as_in_the_oma_cases` |
| int-241 | An Execute of Reboot, after which the client registers again | Both | Yes | `leshan_manages_the_registration_of_our_client_as_in_the_oma_cases`, `we_manage_the_registration_of_our_client_as_in_the_oma_cases`, `we_manage_the_registration_of_leshans_client_as_in_the_oma_cases` |
| int-256 | A Write of `/1/0/0` gets 4.05, and changes nothing | Both | Yes | `leshan_writes_to_our_client_as_in_the_oma_cases`, `we_write_to_our_client_as_in_the_oma_cases`, `leshans_client_refuses_us_as_in_the_oma_cases` |
| int-257 | A Write-Composite of values of two objects, which are read before and after | Both | Yes | `leshan_writes_to_our_client_as_in_the_oma_cases`, `we_write_to_our_client_as_in_the_oma_cases`. Leshan's client does not let its clock be set |
| int-260 | What a Discover says of the Device object, before and after a Write-Attributes of the object and of `/3/0/7` | Both | Partly | `leshan_discovers_the_attributes_of_our_client_as_in_the_oma_cases`, `we_discover_the_attributes_of_our_client_as_in_the_oma_cases`. Yes with a client of 1.0. For a Discover of `/3/0/7` the case has only the link of the resource. A client of 1.1 also lists the instances of it (Core 1.1.1, section 6.3.2), and ours does. The case has no `dim` for `/3/0/11` either, which a client must support (LwM2M 1.0.2, table 3; Core 1.1.1, table 5.1.2.-1), and ours has it |
| int-261 | What a Discover says of `/3/0/11` and its instance, with attributes at each level | Both | Yes | `leshan_discovers_our_client_as_in_the_oma_cases`, `we_discover_our_client_as_in_the_oma_cases`, `we_observe_leshans_client_as_in_the_oma_cases`. Leshan's client does not say what a resource has from the levels above it |
| int-270 | As 1630, which it points to | Both | Yes | `leshan_reads_and_observes_the_objects_of_our_client_as_in_the_oma_cases`, `we_read_and_observe_the_objects_of_our_client_as_in_the_oma_cases` |
| int-271 | A Create of several instances of a resource | Both | Does not apply | `leshan_reads_and_observes_the_objects_of_our_client_as_in_the_oma_cases`, `we_read_and_observe_the_objects_of_our_client_as_in_the_oma_cases`. The case has no steps yet. These tests are about the same |
| int-280 | A Read-Composite of `/3/0/16`, `/3/0/11/0` and `/1/0` | Both | Yes | `leshan_reads_our_client_as_in_the_oma_cases`, `we_read_our_client_as_in_the_oma_cases`, `we_read_leshans_client_as_in_the_oma_cases` |
| int-281 | A Read-Composite leaves out a resource that can only be executed | Both | Yes | `leshan_reads_our_client_as_in_the_oma_cases`, `we_read_our_client_as_in_the_oma_cases`, `we_read_leshans_client_as_in_the_oma_cases` |
| int-290 | As 1635, which it points to | Both | Partly | `leshan_reads_and_observes_the_objects_of_our_client_as_in_the_oma_cases`, `we_read_and_observe_the_objects_of_our_client_as_in_the_oma_cases`. As in 1635 |

## Reporting

| Rule | What it says | For | Have | Shown by |
|---|---|---|---|---|
| int-301 | Two resources of the Device object are observed, each with its own periods, and notifications come regularly | Both | Yes | `leshan_observes_our_client_as_in_the_oma_cases`, `we_observe_our_client_as_in_the_oma_cases`, `we_observe_leshans_client_as_in_the_oma_cases`, `a_change_waits_until_pmin_is_over_and_is_sent_then`, `pmax_notifies_without_a_change`. Leshan's client numbers what it sends after `pmax` as the message before, which is not fresh (RFC 7641, section 3.4). With it the values change |
| int-302 | A Reset ends each of the two | Both | Yes | `leshan_observes_our_client_as_in_the_oma_cases`, `we_observe_our_client_as_in_the_oma_cases`, `a_reset_ends_an_observation`, `each_notification_of_what_is_not_observed_any_more_is_rejected`. Our server rejects the next notification, or sends a GET when none comes first |
| int-303 | A GET with the Observe option 1 ends both | Both | Partly | `leshan_observes_our_client_as_in_the_oma_cases`, `we_observe_our_client_as_in_the_oma_cases`, `we_observe_leshans_client_as_in_the_oma_cases`, `a_get_with_the_token_cancels`, `a_device_is_observed_until_the_application_stops`, `a_cancellation_has_the_options_of_the_request_that_observes`. The case has one GET of `/3/0` for the two. Such a GET has the token and the path of the one observation that it ends (RFC 7641, section 3.6), so each of the two gets its own |
| int-304 | An Observe-Composite of values of two objects, and a notification between the periods | Both | Yes | `leshan_observes_several_paths_of_our_client_as_in_the_oma_cases`, `we_observe_several_paths_of_our_client_as_in_the_oma_cases`, `each_path_of_a_composite_has_attributes_of_its_own` |
| int-305 | An Observe-Composite is ended with a FETCH, and both are answered with the values | Both | Yes | `leshan_observes_several_paths_of_our_client_as_in_the_oma_cases`, `we_observe_several_paths_of_our_client_as_in_the_oma_cases`, `a_composite_observation_is_cancelled_with_its_token`, `several_paths_are_observed_with_one_request_until_the_application_stops`, `an_observation_is_cancelled_once_no_composite_read_is_under_way`, `a_cancellation_has_the_options_of_the_request_that_observes` |
| int-306 | A Send in SenML, which the server takes with 2.04 | Both | Yes | `leshan_observes_several_paths_of_our_client_as_in_the_oma_cases`, `we_observe_several_paths_of_our_client_as_in_the_oma_cases`, `leshans_client_sends_us_values` |
| int-307 | While Mute Send is true nothing is sent, and then again | Both | Yes | `leshan_observes_several_paths_of_our_client_as_in_the_oma_cases`, `we_observe_several_paths_of_our_client_as_in_the_oma_cases`, `a_post_of_a_value_with_its_format_is_a_write`. The case writes one of the two with a POST, as in 228 |
| int-308 | An observed instance that is created later is in the notifications from then on | Both | Yes | `leshan_observes_several_paths_of_our_client_as_in_the_oma_cases`, `we_observe_several_paths_of_our_client_as_in_the_oma_cases` |
| int-309 | An observed instance that is deleted is not in the notifications any more | Both | Partly | `leshan_observes_several_paths_of_our_client_as_in_the_oma_cases`, `we_observe_several_paths_of_our_client_as_in_the_oma_cases`. All of it but the code: the case wants 2.04 for the Delete, which is 2.02 (Transport 1.1.1, table 6.7.-3). Both servers check that they get 2.02 |
| int-310 | A period that is set while an Observe-Composite goes on counts for it | Both | Yes | `leshan_observes_several_paths_of_our_client_as_in_the_oma_cases`, `we_observe_several_paths_of_our_client_as_in_the_oma_cases`. The case calls `/1/0/3` the lifetime, which is `/1/0/1`. We go by the path. It also has 1 for the Observe option that begins the observation, which is 0 (RFC 7641, section 2) |
| int-311 | A Send of `/1/0/1` and `/3/0/11/0` | Both | Yes | `leshan_observes_several_paths_of_our_client_as_in_the_oma_cases`, `we_observe_several_paths_of_our_client_as_in_the_oma_cases`, `leshans_client_sends_us_values` |

## Security

| Rule | What it says | For | Have | Shown by |
|---|---|---|---|---|
| int-401 | A Register and a Read of `/3/0` over DTLS with a pre-shared key | Both | Yes | `our_client_talks_with_leshan_over_dtls_as_in_oma_cases_401_and_402`, `we_bootstrap_our_client_and_leshans_with_keys_as_in_oma_case_1` |
| int-402 | The same with certificates | Both | Yes | `our_client_talks_with_leshan_over_dtls_as_in_oma_cases_401_and_402`, `we_bootstrap_our_client_and_leshans_with_certificates_as_in_oma_case_2`, `a_server_has_a_certificate_with_its_name` |
| int-403 | The name in the certificate of the server is not that of its URI, and the handshake fails | Both | Partly | `our_client_and_leshan_trust_the_same_authority`, `a_client_of_lwm2m_1_0_also_compares_the_name_of_a_server_that_it_knows_in_full`, `only_a_certificate_that_is_not_known_in_full_needs_the_name`. Yes with a client of 1.0. In the case the client has the very certificate of the server. One of 1.1 does not compare the name then (Transport 1.1.1, section 5.2.8.3), and connects. It does compare it when it has only the authority or the key |
| int-404 | TLS with certificates | Both | Does not apply | We have no TCP |
| int-405 | OSCORE | Both | Does not apply | We have no OSCORE, which is optional |

## Device

| Rule | What it says | For | Have | Shown by |
|---|---|---|---|---|
| int-551 | As 215, which it points to | Both | Yes | `leshan_writes_to_our_client_as_in_the_oma_cases`, `we_write_to_our_client_as_in_the_oma_cases`, `we_write_to_leshans_client_as_in_the_oma_cases` |
| int-555 | Disable, and the De-register that follows | Both | Does not apply | `leshan_manages_the_registration_of_our_client_as_in_the_oma_cases`, `we_manage_the_registration_of_our_client_as_in_the_oma_cases`. The case has no steps yet. These tests are about the same |
| int-556 | As 104, which it points to | Both | Yes | `leshan_manages_the_registration_of_our_client_as_in_the_oma_cases`, `we_manage_the_registration_of_our_client_as_in_the_oma_cases`, `we_manage_the_registration_of_leshans_client_as_in_the_oma_cases`, `the_server_triggers_an_update`, `an_update_begins_the_lifetime_anew` |
| int-560 | Notifications that are kept while they cannot be sent | Both | Does not apply | `a_disabled_server_gets_what_was_stored_once_it_observes_again`. The case has no steps yet. This test is about the same |
| int-565 | A Create of a Server object | Both | Does not apply | The case has no steps yet |
| int-566 | A Delete of a Server object | Both | Does not apply | The case has no steps yet |
| int-651 | A partial update of `/3/0` in TLV with the time and its zone, a Read, and a Write of the values from before | Both | Yes | `leshan_writes_to_our_client_as_in_the_oma_cases`, `we_write_to_our_client_as_in_the_oma_cases` |
| int-652 | A Read of `/3/0/3` in the format that the client prefers | Both | Yes | `leshan_reads_our_client_as_in_the_oma_cases`, `we_read_our_client_as_in_the_oma_cases` |
| int-655 | As 241, which it points to | Both | Yes | `leshan_manages_the_registration_of_our_client_as_in_the_oma_cases`, `we_manage_the_registration_of_our_client_as_in_the_oma_cases`, `we_manage_the_registration_of_leshans_client_as_in_the_oma_cases` |
| int-656 | An Execute of Factory Reset | Both | Does not apply | The case has no steps yet |
| int-657 | What the resource Error Code says | Both | Does not apply | The case has no steps yet |
| int-660 | As 301, which it points to | Both | Yes | `leshan_observes_our_client_as_in_the_oma_cases`, `we_observe_our_client_as_in_the_oma_cases`, `we_observe_leshans_client_as_in_the_oma_cases` |
| int-661 | More about notifications of the Device object | Both | Does not apply | `leshan_observes_our_client_as_in_the_oma_cases`, `we_observe_our_client_as_in_the_oma_cases`. The case has no steps yet. These tests are about the same |
| int-670 | Several instances of a resource of the Device object | Both | Does not apply | The case has no steps yet |
| int-680 | A Create of the Device object gets 4.05 | Both | Yes | `leshan_writes_to_our_client_as_in_the_oma_cases`, `we_write_to_our_client_as_in_the_oma_cases`, `a_create_that_is_wrong_creates_nothing`. One with the ID of the instance that is there gets 4.00 (Core 1.1.1, section 8.2.3), which the case does not speak of. Leshan's client has 4.00 for any |
| int-685 | A Delete of the Device object gets 4.05 | Both | Yes | `leshan_writes_to_our_client_as_in_the_oma_cases`, `we_write_to_our_client_as_in_the_oma_cases`, `leshans_client_refuses_us_as_in_the_oma_cases` |

## Connectivity Monitoring, Firmware Update, Location and Connectivity Statistics

| Rule | What it says | For | Have | Shown by |
|---|---|---|---|---|
| int-701 | A Read of `/4/0` | Both | Yes | `leshan_reads_and_observes_the_objects_of_our_client_as_in_the_oma_cases`, `we_read_and_observe_the_objects_of_our_client_as_in_the_oma_cases` |
| int-705 | Writes of `/4/0` | Both | Does not apply | The object has nothing that can be written, and the case says so |
| int-710 | `/4/0` is observed with periods, and its values change | Both | Yes | `leshan_reads_and_observes_the_objects_of_our_client_as_in_the_oma_cases`, `we_read_and_observe_the_objects_of_our_client_as_in_the_oma_cases` |
| int-711 | More about notifications of Connectivity Monitoring | Both | Does not apply | The case has no steps yet |
| int-720 | Several instances of a resource of Connectivity Monitoring | Both | Does not apply | The case has no steps yet |
| int-730 | A Create of Connectivity Monitoring | Both | Does not apply | The case has no steps yet |
| int-735 | A Delete of Connectivity Monitoring | Both | Does not apply | The case has no steps yet |
| int-751 | A Read of `/5/0` has the state, the result and what the client supports | Both | Yes | `leshan_loads_firmware_into_our_client_as_in_the_oma_cases`, `we_load_firmware_into_our_client_as_in_the_oma_cases` |
| int-755 | A package of one zero byte resets the state, and a right one gets to Downloaded | Both | Yes | `leshan_loads_firmware_into_our_client_as_in_the_oma_cases`, `we_load_firmware_into_our_client_as_in_the_oma_cases`, `an_empty_package_or_uri_cancels` |
| int-756 | The same with an empty URI and a right one | Both | Yes | `leshan_loads_firmware_into_our_client_as_in_the_oma_cases`, `we_load_firmware_into_our_client_as_in_the_oma_cases`. The steps name `/5/0/0`, which has no URI. We take `/5/0/1`, as the title of the case does |
| int-760 | The state is observed while a package is written | Both | Yes | `leshan_loads_firmware_into_our_client_as_in_the_oma_cases`, `we_load_firmware_into_our_client_as_in_the_oma_cases` |
| int-770 | A package is written and installed, and the client has the new version | Both | Yes | `leshan_has_our_client_install_firmware_as_in_the_oma_cases`, `we_have_our_client_install_firmware_as_in_the_oma_cases` |
| int-771 | The same with a URI of another protocol than CoAP | Both | Yes | `leshan_has_our_client_install_firmware_as_in_the_oma_cases`, `we_have_our_client_install_firmware_as_in_the_oma_cases`. The application fetches the package. Here the test stands for it, and nothing goes over HTTPS |
| int-772 | An Execute of Update without a package gets 4.05, and changes nothing | Both | Yes | `leshan_loads_firmware_into_our_client_as_in_the_oma_cases`, `we_load_firmware_into_our_client_as_in_the_oma_cases` |
| int-773 | A package that is too large for the device: result 2 | Both | Yes | `our_client_tells_leshan_why_there_is_no_firmware_as_in_the_oma_cases`, `our_client_tells_us_why_there_is_no_firmware_as_in_the_oma_cases`. For 773 to 778 the device of the test says what went wrong, and the package does not do it. The number of the state Downloaded is 3 in this case and the next, and 2 in the specification (Core 1.1.1, table E.6-2) |
| int-774 | The device has no memory left for the download | Both | Partly | `our_client_tells_leshan_why_there_is_no_firmware_as_in_the_oma_cases`, `our_client_tells_us_why_there_is_no_firmware_as_in_the_oma_cases`. All of it but the result: the case wants 2, and that is 3 (Core 1.1.1, table E.6-2) |
| int-775 | The connection is lost during the download: result 4 | Both | Yes | `our_client_tells_leshan_why_there_is_no_firmware_as_in_the_oma_cases`, `our_client_tells_us_why_there_is_no_firmware_as_in_the_oma_cases`, `a_transfer_that_stops_is_a_lost_connection` |
| int-776 | The package is damaged: result 5 | Both | Yes | `our_client_tells_leshan_why_there_is_no_firmware_as_in_the_oma_cases`, `our_client_tells_us_why_there_is_no_firmware_as_in_the_oma_cases` |
| int-777 | The package is of a type that the device does not take: result 6 | Both | Partly | `our_client_tells_leshan_why_there_is_no_firmware_as_in_the_oma_cases`, `our_client_tells_us_why_there_is_no_firmware_as_in_the_oma_cases`. All of it but the last state: the case wants Downloading (1), while an error in a download leads to Idle (0) (Core 1.1.1, figure E.6.1-1), as in the other cases |
| int-778 | The URI is wrong: result 7 | Both | Yes | `our_client_tells_leshan_why_there_is_no_firmware_as_in_the_oma_cases`, `our_client_tells_us_why_there_is_no_firmware_as_in_the_oma_cases` |
| int-779 | The package cannot be installed: result 8, the state Downloaded, and the version from before | Both | Yes | `leshan_has_our_client_install_firmware_as_in_the_oma_cases`, `we_have_our_client_install_firmware_as_in_the_oma_cases` |
| int-780 | A URI with a protocol that the device does not have | Both | Does not apply | `a_uri_that_cannot_be_fetched_never_reaches_the_firmware`, `leshan_gives_a_uri_and_our_client_says_how_it_went`. The case has no steps yet. These tests are about the same |
| int-801 | A Read of `/6/0` | Both | Yes | `leshan_reads_and_observes_the_objects_of_our_client_as_in_the_oma_cases`, `we_read_and_observe_the_objects_of_our_client_as_in_the_oma_cases` |
| int-805 | Writes of `/6/0` | Both | Does not apply | The object has nothing that can be written, and the case says so |
| int-810 | `/6/0` is observed with periods, and its values change | Both | Yes | `leshan_reads_and_observes_the_objects_of_our_client_as_in_the_oma_cases`, `we_read_and_observe_the_objects_of_our_client_as_in_the_oma_cases` |
| int-811 | More about notifications of Location | Both | Does not apply | The case has no steps yet |
| int-820 | Several instances of a resource of Location | Both | Does not apply | The case has no steps yet |
| int-830 | A Create of Location | Both | Does not apply | The case has no steps yet |
| int-835 | A Delete of Location | Both | Does not apply | The case has no steps yet |
| int-901 | The statistics are started and stopped, and read | Both | Yes | `leshan_reads_and_observes_the_objects_of_our_client_as_in_the_oma_cases`, `we_read_and_observe_the_objects_of_our_client_as_in_the_oma_cases`, `a_server_starts_and_stops_the_statistics` |
| int-905 | A Write of the collection period `/7/0/8`, which is read before and after | Both | Yes | `leshan_reads_and_observes_the_objects_of_our_client_as_in_the_oma_cases`, `we_read_and_observe_the_objects_of_our_client_as_in_the_oma_cases` |
| int-910 | `/7/0` is observed while the statistics go on | Both | Yes | `leshan_reads_and_observes_the_objects_of_our_client_as_in_the_oma_cases`, `we_read_and_observe_the_objects_of_our_client_as_in_the_oma_cases` |
| int-911 | More about notifications of Connectivity Statistics | Both | Does not apply | The case has no steps yet |
| int-920 | Several instances of a resource of Connectivity Statistics | Both | Does not apply | The case has no steps yet |
| int-930 | A Create of Connectivity Statistics | Both | Does not apply | The case has no steps yet |
| int-935 | A Delete of Connectivity Statistics | Both | Does not apply | The case has no steps yet |

## Several servers

| Rule | What it says | For | Have | Shown by |
|---|---|---|---|---|
| int-950 | A client registers with two servers | Both | Yes | `our_client_has_leshans_server_and_ours_as_in_oma_cases_950_and_951`. Leshan's server and ours |
| int-951 | Each server sets its own periods on `/3/0`, and a Discover shows each only those | Both | Yes | `our_client_has_leshans_server_and_ours_as_in_oma_cases_950_and_951` |

## Objects that an application adds

| Rule | What it says | For | Have | Shown by |
|---|---|---|---|---|
| int-1200 | A Read of `/10/0` of version 1.0 in TLV | Both | Yes | `we_ask_our_client_of_its_cellular_network_as_in_the_oma_cases`. With our two sides |
| int-1201 | A Discover shows that the object 10 is of version 1.1, and a Read has its power saving modes | Both | Yes | `we_ask_our_client_of_its_cellular_network_as_in_the_oma_cases`. With our two sides |
| int-1202 | The power saving modes are read, and those in use written | Both | Yes | `we_ask_our_client_of_its_cellular_network_as_in_the_oma_cases`. With our two sides |
| int-1203 | The power saving modes are observed with periods | Both | Yes | `we_ask_our_client_of_its_cellular_network_as_in_the_oma_cases`. With our two sides |
| int-1204 | The timers of the object 10 are observed with periods | Both | Partly | `we_ask_our_client_of_its_cellular_network_as_in_the_oma_cases`. With our two sides. All of the 1.1 document, which has version 1.1 of the object 10 in the Discover. The 1.0 document has `ver=1.0` there. A client may leave that version out (LwM2M 1.0.2, table 19; Core 1.1.1, table 7.2.3.-1), and ours does |
| int-1250 | A second access point is created, listed in an Update, enabled and in use (the ID has `CONMGMT` in it) | Both | Yes | `leshan_manages_the_connectivity_of_our_client_as_in_the_oma_cases`, `we_manage_the_connectivity_of_our_client_as_in_the_oma_cases`. The criteria name the resource 7 of the Device object for the trigger of the Update, which is `/1/x/8` |
| int-1350 | A server has the client change to WLAN and back with the object 13 (the ID has `CONMGMT` in it) | Both | Partly | `leshan_manages_the_connectivity_of_our_client_as_in_the_oma_cases`, `we_manage_the_connectivity_of_our_client_as_in_the_oma_cases`, `a_device_with_a_new_address_registers_again`. All of it but the Update that the case wants from the new address. Without DTLS a client MUST register again then (Transport 1.1.1, section 6.4.3), and ours does. The test turns no radio on: the client gets another port |
| int-1600 | Reads of the Portfolio object | Both | Does not apply | `leshan_reads_our_client_as_in_the_oma_cases`, `we_read_our_client_as_in_the_oma_cases`, `leshan_reads_and_observes_the_objects_of_our_client_as_in_the_oma_cases`, `we_read_and_observe_the_objects_of_our_client_as_in_the_oma_cases`. The case has no steps yet. These tests are about the same |
| int-1605 | Writes of the Portfolio object | Both | Does not apply | `leshan_writes_to_our_client_as_in_the_oma_cases`, `we_write_to_our_client_as_in_the_oma_cases`. The case has no steps yet. These tests are about the same |
| int-1610 | Notifications about the Portfolio object | Both | Does not apply | `leshan_observes_several_paths_of_our_client_as_in_the_oma_cases`, `we_observe_several_paths_of_our_client_as_in_the_oma_cases`. The case has no steps yet. These tests are about the same |
| int-1611 | More about notifications of the Portfolio object | Both | Does not apply | `leshan_observes_several_paths_of_our_client_as_in_the_oma_cases`, `we_observe_several_paths_of_our_client_as_in_the_oma_cases`. The case has no steps yet. These tests are about the same |
| int-1620 | A Create of several instances of a resource | Both | Does not apply | `leshan_reads_and_observes_the_objects_of_our_client_as_in_the_oma_cases`, `we_read_and_observe_the_objects_of_our_client_as_in_the_oma_cases`. The case has no steps yet. These tests are about the same |
| int-1630 | A second Portfolio is created, and a Discover and a Read show both | Both | Yes | `leshan_reads_and_observes_the_objects_of_our_client_as_in_the_oma_cases`, `we_read_and_observe_the_objects_of_our_client_as_in_the_oma_cases` |
| int-1635 | Each Portfolio is deleted, and a Discover has only the object | Both | Partly | `leshan_reads_and_observes_the_objects_of_our_client_as_in_the_oma_cases`, `we_read_and_observe_the_objects_of_our_client_as_in_the_oma_cases`. All of it but the code: the case wants 2.04 for a Delete, as 309 does, and it is 2.02 |
| int-1900 | The data in `/19/0` is observed with periods | Both | Partly | `leshan_reads_and_observes_the_objects_of_our_client_as_in_the_oma_cases`, `we_read_and_observe_the_objects_of_our_client_as_in_the_oma_cases`. All of the 1.1 document, which has version 1.1 of the object 19 in the Discover. The 1.0 document has `ver=1.0` there. A client may leave that version out (LwM2M 1.0.2, table 19; Core 1.1.1, table 7.2.3.-1), and ours does |
| int-1901 | Data is written to `/19/1`, and read | Both | Yes | `leshan_reads_and_observes_the_objects_of_our_client_as_in_the_oma_cases`, `we_read_and_observe_the_objects_of_our_client_as_in_the_oma_cases` |
| int-2000 | `/20/0/4011` is written, and read | Both | Yes | `we_use_the_event_log_of_our_client_as_in_the_oma_cases`. With our two sides |
| int-2001 | A Read of `/20/0` in TLV | Both | Yes | `we_use_the_event_log_of_our_client_as_in_the_oma_cases`. With our two sides |
