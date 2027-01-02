//! What a bootstrap server can do by default, as the specification has it, where a setting can keep
//! it from that.

use super::*;
use crate::CanWrite;

const LAMP: u16 = 3311;
const IS_ON: u16 = 5850;
const DIMMER: u16 = 5851;
const HOURS: u16 = 5852;
const COLOUR: u16 = 5706;

/// Lamps of an application, which has written nothing for a bootstrap server.
#[derive(Default)]
struct Lamps {
    values: BTreeMap<u16, Values>,
    /// Whether servers can delete one.
    can_delete: bool,
    /// Whether they can write to one and make one.
    is_read_only: bool,
}

const LAMPS: Definition<'static> = Definition::new(
    LAMP,
    &[
        Resource::read_write(IS_ON, ValueType::Boolean).mandatory(),
        Resource::read_write(DIMMER, ValueType::Integer),
        Resource::read(HOURS, ValueType::Integer).mandatory(),
        Resource::read(COLOUR, ValueType::String),
    ],
)
.multiple();

impl Object for Lamps {
    fn definition(&self) -> Definition<'_> {
        LAMPS
    }

    fn instances(&self) -> Vec<u16> {
        self.values.keys().copied().collect()
    }

    fn has(&self, instance: u16, resource: u16) -> bool {
        resource == HOURS || self.values[&instance].contains_key(&resource)
    }

    fn read(
        &mut self,
        instance: u16,
        resource: u16,
        _: &mut Request<Contents>,
    ) -> Result<Contents, Error> {
        match resource {
            HOURS => Ok(7.into()),
            _ => Ok(self.values[&instance][&resource].clone()),
        }
    }

    fn write(&mut self, instance: u16, values: Values, request: &mut Request) -> Result<(), Error> {
        assert_eq!(request.server(), u16::MAX);
        if self.is_read_only {
            return Err(Error::NotAllowed);
        }
        self.values.get_mut(&instance).unwrap().extend(values);
        Ok(())
    }

    fn can_write(&self, values: &BTreeMap<u16, Values>, _: u16) -> CanWrite {
        if self.is_read_only {
            return CanWrite::CannotTell;
        }
        let too_bright = |values: &Values| values.get(&DIMMER) == Some(&101.into());
        match values.values().any(too_bright) {
            true => CanWrite::No(Error::BadRequest),
            false => CanWrite::Yes,
        }
    }

    fn create(&mut self, new: BTreeMap<u16, Values>, _: &mut Request) -> Result<(), Error> {
        if self.is_read_only {
            return Err(Error::NotAllowed);
        }
        self.values.extend(new);
        Ok(())
    }

    fn delete(&mut self, instance: u16, _: &mut Request) -> Result<(), Error> {
        if !self.can_delete {
            return Err(Error::NotAllowed);
        }
        self.values.remove(&instance);
        Ok(())
    }
}

/// A device with these lamps, which the bootstrap server has given an account.
fn with_lamps(config: Config, lamps: &[u16], can_delete: bool) -> Setup {
    let mut setup = with_object(config, lamps, can_delete, false).accepted();
    setup.write_server(1, 101);
    setup
}

fn with_object(config: Config, lamps: &[u16], can_delete: bool, is_read_only: bool) -> Setup {
    let account = SecurityAccount::bootstrap(BOOTSTRAP_URI, Credentials::None);
    let mut setup = Setup::with(config, account);
    let off = Values::from([(IS_ON, false.into()), (DIMMER, 10.into())]);
    let values = lamps.iter().map(|id| (*id, off.clone())).collect();
    setup.more = vec![Box::new(Lamps {
        values,
        can_delete,
        is_read_only,
    })];
    setup
}

fn lamp(instance: u16, resource: u16, value: impl Into<Value>) -> Node {
    Node::new(Path::Resource(LAMP, instance, resource), value.into())
}

#[test]
fn an_object_of_the_application_is_written_made_and_deleted() {
    let mut setup = with_lamps(Config::default(), &[0, 1], true);
    // What is for the device to say is left out when the device need not have it.
    let hours = [lamp(0, IS_ON, true), lamp(0, HOURS, 1)];
    assert_eq!(setup.write("/3311/0", &hours), ResponseType::BadRequest);
    let on = [lamp(0, IS_ON, true), lamp(0, COLOUR, "red")];
    assert_eq!(setup.write("/3311/0", &on), ResponseType::Changed);
    let dimmed = [lamp(0, DIMMER, 20)];
    assert_eq!(setup.write("/3311/0/5851", &dimmed), ResponseType::Changed);
    assert_eq!(setup.delete("/3311/1"), ResponseType::Deleted);
    let new = [lamp(2, IS_ON, true)];
    assert_eq!(setup.write("/3311/2", &new), ResponseType::Changed);
    let hours = [lamp(0, HOURS, 1)];
    let refused = setup.write("/3311/0/5852", &hours);
    assert_eq!(refused, ResponseType::BadRequest);
    // Nothing is done until the end.
    assert_eq!(setup.instances(LAMP), [0, 1]);
    assert_eq!(setup.holds(LAMP, IS_ON), Some(false.into()));

    assert_eq!(setup.finish(), ResponseType::Changed);
    assert_eq!(setup.instances(LAMP), [0, 2]);
    assert_eq!(setup.holds(LAMP, IS_ON), Some(true.into()));
    assert_eq!(setup.holds(LAMP, DIMMER), Some(20.into()));
    assert_eq!(setup.holds(LAMP, HOURS), Some(7.into()));
}

#[test]
fn a_write_that_leaves_a_value_out_is_done_also_when_the_object_cannot_clear_it() {
    let mut setup = with_lamps(Config::default(), &[0], true);
    let on = [lamp(0, IS_ON, true)];
    assert_eq!(setup.write("/3311/0", &on), ResponseType::Changed);
    assert_eq!(setup.finish(), ResponseType::Changed);
    assert_eq!(setup.holds(LAMP, IS_ON), Some(true.into()));
    assert_eq!(setup.holds(LAMP, DIMMER), Some(10.into()));
}

#[test]
fn a_bootstrap_server_is_told_that_an_object_of_the_application_has_not_taken_a_write() {
    for (id, stores_first) in [(0, false), (5, false), (0, true), (5, true)] {
        let mut setup = with_object(Config::default(), &[0], true, true);
        if stores_first {
            setup.bootstrap.store_first = true;
        }
        let mut setup = setup.accepted();
        setup.write_server(1, 101);
        let path = format!("/3311/{id}");
        let on = [lamp(id, IS_ON, true)];
        assert_eq!(setup.write(&path, &on), ResponseType::Changed);
        let offset = [of(3, 14, "+01:00")];
        assert_eq!(setup.write("/3/0/14", &offset), ResponseType::Changed);
        let what = Inconsistency::Object(LAMP);
        if stores_first {
            setup.receive(&request(RequestType::Post, "/bs"));
            let Event::Finished { changes, .. } = setup.event() else {
                panic!("it goes on");
            };
            let stored = setup.call(|it, objects, now| it.stored(&changes, objects, now));
            assert_eq!(stored, Err(StoredError::NotTaken(what.clone())));
            assert_eq!(code(&setup.sent()), ResponseType::NotAcceptable);
            let Event::Failed { failure, .. } = setup.event() else {
                panic!("it has not failed");
            };
            assert_eq!(failure, Failure::NotTaken(what));
        } else {
            setup.refused_as(what);
        }
        // Nothing else is done either.
        assert_eq!(setup.instances(LAMP), [0]);
        assert_eq!(setup.device.utc_offset, None);
        assert!(setup.server.accounts.is_empty());
        if !stores_first {
            // It goes on without that.
            assert_eq!(setup.delete(&path), ResponseType::Deleted);
            assert_eq!(setup.finish(), ResponseType::Changed);
            assert_eq!(setup.device.utc_offset.as_deref(), Some("+01:00"));
        }
    }
}

#[test]
fn what_an_object_of_the_application_holds_counts_once_it_is_written() {
    for (lamps, is_written, fits) in [(1, true, true), (40, false, true), (40, true, false)] {
        let config = Config {
            max_stored_size: 4000,
            ..Config::default()
        };
        let lamps: Vec<_> = (0..lamps).collect();
        let mut setup = with_lamps(config, &lamps, true);
        if is_written {
            let on = [lamp(0, IS_ON, true)];
            assert_eq!(setup.write("/3311/0", &on), ResponseType::Changed);
        }
        match fits {
            true => assert_eq!(setup.finish(), ResponseType::Changed),
            false => setup.refused_as(Inconsistency::TooLarge),
        }
    }
}

#[test]
fn an_object_with_accounts_or_rights_that_is_not_configurable_is_closed() {
    for id in [2, 21] {
        let mut setup = Setup::new();
        setup.more = vec![Box::new(Closed(id))];
        let mut setup = setup.accepted();
        setup.write_server(1, 101);
        let path = format!("/{id}/0");
        let written = setup.write(&path, &[of(id, 0, 3)]);
        assert_eq!(written, ResponseType::BadRequest);
        assert_eq!(setup.delete(&path), ResponseType::BadRequest);
        assert_eq!(setup.delete(&format!("/{id}")), ResponseType::BadRequest);
    }
}

/// An object that takes everything, and does not say that a bootstrap server can configure it.
struct Closed(u16);

impl Object for Closed {
    fn definition(&self) -> Definition<'_> {
        const RESOURCES: &[Resource] = &[Resource::read_write(0, ValueType::Integer)];
        Definition::new(self.0, RESOURCES).multiple()
    }

    fn read(&mut self, _: u16, _: u16, _: &mut Request<Contents>) -> Result<Contents, Error> {
        Ok(3.into())
    }

    fn write(&mut self, _: u16, _: Values, _: &mut Request) -> Result<(), Error> {
        panic!("it is written");
    }

    fn delete(&mut self, _: u16, _: &mut Request) -> Result<(), Error> {
        panic!("it is deleted");
    }

    fn accepts(&self, _: &BTreeMap<u16, Change>) -> bool {
        true
    }
}

/// LwM2M Core 1.1, section 6.1.7.6.
#[test]
fn a_delete_of_everything_takes_what_an_application_can_delete() {
    let mut setup = with_lamps(Config::default(), &[0, 1], true);
    assert_eq!(setup.delete("/"), ResponseType::Deleted);
    setup.write_server(1, 101);
    assert_eq!(setup.finish(), ResponseType::Changed);
    assert!(setup.instances(LAMP).is_empty());
    assert_eq!(setup.instances(3), [0]);
}

#[test]
fn a_bootstrap_server_is_told_that_an_object_of_the_application_has_not_deleted_an_instance() {
    for path in ["/", "/3311", "/3311/1"] {
        for stores_first in [false, true] {
            let mut setup = with_object(Config::default(), &[0, 1], false, false);
            setup.bootstrap.store_first = stores_first;
            let mut setup = setup.accepted();
            assert_eq!(setup.delete(path), ResponseType::Deleted);
            setup.write_server(1, 101);
            let what = Inconsistency::Object(LAMP);
            if stores_first {
                setup.receive(&request(RequestType::Post, "/bs"));
                let Event::Finished { changes, .. } = setup.event() else {
                    panic!("it goes on");
                };
                let stored = setup.call(|it, objects, now| it.stored(&changes, objects, now));
                assert_eq!(stored, Err(StoredError::NotTaken(what.clone())));
                assert_eq!(code(&setup.sent()), ResponseType::NotAcceptable);
                let Event::Failed { failure, .. } = setup.event() else {
                    panic!("it has not failed");
                };
                assert_eq!(failure, Failure::NotTaken(what));
            } else {
                setup.refused_as(what);
            }
            // The accounts are as they were.
            assert!(setup.server.accounts.is_empty());
            assert!(setup.security.accounts.keys().eq([&0]));
            assert_eq!(setup.instances(LAMP), [0, 1]);
            if stores_first {
                continue;
            }
            // It can keep them, by writing them again.
            for id in [0, 1] {
                let path = format!("/3311/{id}");
                let on = [lamp(id, IS_ON, true)];
                assert_eq!(setup.write(&path, &on), ResponseType::Changed);
            }
            assert_eq!(setup.finish(), ResponseType::Changed);
            assert_eq!(setup.instances(LAMP), [0, 1]);
            assert_eq!(setup.holds(LAMP, IS_ON), Some(true.into()));
            assert!(setup.server.accounts.keys().eq([&1]));
        }
    }
}

/// An object that says it has deleted its instance, and still has it.
struct Stubborn {
    id: u16,
    is_configurable: bool,
    /// Whether it says that it can be configured.
    accepts: bool,
}

impl Object for Stubborn {
    fn definition(&self) -> Definition<'_> {
        const RESOURCES: &[Resource] = &[Resource::read_write(0, ValueType::Integer)];
        let definition = Definition::new(self.id, RESOURCES);
        match self.is_configurable {
            true => definition.configurable(),
            false => definition,
        }
    }

    fn read(&mut self, _: u16, _: u16, _: &mut Request<Contents>) -> Result<Contents, Error> {
        Ok(3.into())
    }

    fn delete(&mut self, _: u16, _: &mut Request) -> Result<(), Error> {
        Ok(())
    }

    fn accepts(&self, _: &BTreeMap<u16, Change>) -> bool {
        self.accepts
    }

    fn configure(&mut self, _: BTreeMap<u16, Change>) {}
}

#[test]
fn an_instance_that_is_still_there_after_a_delete_is_not_consistent_whatever_the_object_says() {
    for (id, is_configurable, accepts) in [
        (LAMP, false, false),
        (LAMP, true, true),
        // These are not even asked, as they are not open to a bootstrap server.
        (LAMP, true, false),
        (21, false, false),
    ] {
        let mut setup = with_lamps(Config::default(), &[], true);
        setup.more = vec![Box::new(Stubborn {
            id,
            is_configurable,
            accepts,
        })];
        assert_eq!(setup.delete("/"), ResponseType::Deleted);
        setup.write_server(1, 101);
        setup.refused_as(Inconsistency::Object(id));
        assert!(setup.server.accounts.is_empty());
        // Without that Delete nothing is wrong with it.
        let mut setup = with_lamps(Config::default(), &[], true);
        setup.more = vec![Box::new(Stubborn {
            id,
            is_configurable,
            accepts,
        })];
        assert_eq!(setup.finish(), ResponseType::Changed);
    }
}

#[test]
fn what_other_objects_of_the_application_have_deleted_before_one_refuses_stays_deleted() {
    let mut setup = with_lamps(Config::default(), &[0], true);
    let later = Stubborn {
        id: LAMP + 1,
        is_configurable: false,
        accepts: false,
    };
    setup.more.push(Box::new(later));
    assert_eq!(setup.delete("/"), ResponseType::Deleted);
    setup.write_server(1, 101);
    setup.refused_as(Inconsistency::Object(LAMP + 1));
    assert!(setup.instances(LAMP).is_empty());
    // Those that are configurable have nothing of it.
    assert!(setup.server.accounts.is_empty());
}

#[test]
fn what_an_object_of_the_application_does_not_take_is_not_consistent() {
    for (path, nodes) in [
        // It says so itself.
        ("/3311/0", [lamp(0, DIMMER, 101)]),
        // A new one has to have whether it is on.
        ("/3311/5", [lamp(5, DIMMER, 10)]),
        ("/3311/5/5851", [lamp(5, DIMMER, 10)]),
    ] {
        let mut setup = with_lamps(Config::default(), &[0], true);
        assert_eq!(setup.write(path, &nodes), ResponseType::Changed);
        setup.refused_as(Inconsistency::Object(LAMP));
        assert_eq!(setup.instances(LAMP), [0]);
        assert_eq!(setup.holds(LAMP, DIMMER), Some(10.into()));
    }
}

#[test]
fn only_what_is_configurable_changes_when_the_application_wants_that() {
    let config = Config {
        only_configurable: true,
        ..Config::default()
    };
    // Whether it could delete one does not matter.
    let mut setup = with_lamps(config, &[0], false);
    let on = [lamp(0, IS_ON, true)];
    for path in ["/3311/0", "/3311/0/5850"] {
        assert_eq!(setup.write(path, &on), ResponseType::BadRequest);
    }
    for path in ["/3311", "/3311/0"] {
        assert_eq!(setup.delete(path), ResponseType::BadRequest);
    }
    assert_eq!(setup.delete("/"), ResponseType::Deleted);
    setup.write_server(1, 101);
    assert_eq!(setup.finish(), ResponseType::Changed);
    assert_eq!(setup.instances(LAMP), [0]);
    assert_eq!(setup.holds(LAMP, IS_ON), Some(false.into()));
}

#[test]
fn a_bootstrap_server_sets_the_clock_and_what_only_the_device_knows_stays() {
    use core::sync::atomic::{AtomicI64, Ordering};
    static TIME: AtomicI64 = AtomicI64::new(5);
    let mut setup = Setup::new();
    setup.device.clock = Some(|| TIME.load(Ordering::Relaxed));
    setup.device.set_clock = Some(|time| {
        TIME.store(time, Ordering::Relaxed);
        Ok(())
    });
    setup.more = vec![Box::new(Place::default())];
    let mut setup = setup.accepted();
    setup.write_server(1, 101);
    let time = [of(3, 13, Value::Time(7))];
    assert_eq!(setup.write("/3/0/13", &time), ResponseType::Changed);
    // The MUST has no exception (section 6.1.7.5). The value is that of the sensor.
    for measured in [of(3304, 5700, 1.5), of(3304, 5601, 1.5)] {
        let path = measured.path.to_string();
        assert_eq!(setup.write(&path, &[measured]), ResponseType::Changed);
    }
    let wrong = [of(3304, 5700, "warm")];
    assert_eq!(
        setup.write("/3304/0/5700", &wrong),
        ResponseType::BadRequest
    );
    let place = [
        of(3304, 5750, "attic"),
        of(3304, 5700, 1.5),
        of(3304, 5601, 1.5),
    ];
    assert_eq!(setup.write("/3304/0", &place), ResponseType::Changed);
    assert_eq!(setup.holds(3, 13), Some(Value::Time(5).into()));
    assert_eq!(setup.finish(), ResponseType::Changed);
    assert_eq!(setup.holds(3, 13), Some(Value::Time(7).into()));
    let Event::Finished { changes, .. } = setup.event() else {
        panic!("it goes on");
    };
    let written = Change::Replace(Values::from([(5750, "attic".into())]));
    assert_eq!(changes.of(3304), Some(&BTreeMap::from([(0, written)])));
}

#[test]
fn a_time_that_the_device_cannot_set_stays_and_the_bootstrap_goes_on() {
    use ResponseType::{BadRequest, Changed};
    for (config, clock, answer) in [
        (Config::default(), Some((|| 5) as fn() -> i64), Changed),
        (Config::default().protected(), Some(|| 5), BadRequest),
        // It does not have the resource.
        (Config::default(), None, BadRequest),
    ] {
        let account = SecurityAccount::bootstrap(BOOTSTRAP_URI, Credentials::None);
        let mut setup = Setup::with(config, account);
        setup.device.clock = clock;
        let mut setup = setup.accepted();
        setup.write_server(1, 101);
        let time = of(3, 13, Value::Time(7));
        assert_eq!(setup.write("/3/0/13", slice::from_ref(&time)), answer);
        let both = [time, of(3, 14, "+01:00")];
        assert_eq!(setup.write("/3/0", &both), ResponseType::Changed);
        assert_eq!(setup.finish(), ResponseType::Changed);
        assert_eq!(setup.holds(3, 14), Some("+01:00".into()));
        let time = clock.map(|_| Value::Time(5).into());
        assert_eq!(setup.holds(3, 13), time);
    }
}

const TIMEOUT: Duration = Duration::from_secs(60);

/// A bootstrap that is done, whose server has an account for a minute more.
fn done(config: Config, change: fn(Bootstrap<Closure>) -> Bootstrap<Closure>) -> Setup {
    let account = SecurityAccount::bootstrap(BOOTSTRAP_URI, Credentials::None);
    let mut setup = Setup::with(config, account);
    let account = setup.security.accounts.get_mut(&0).unwrap();
    account.account_timeout = Some(60);
    let parameters = setup.bootstrap.parameters.clone();
    let config = setup.bootstrap.config.clone();
    let random: Closure = |bytes| bytes.fill(4);
    setup.bootstrap = change(Bootstrap::new(parameters, config, random).unwrap());
    let mut setup = setup.accepted();
    setup.write_server(1, 101);
    assert_eq!(setup.finish(), ResponseType::Changed);
    match setup.event() {
        Event::Finished {
            account_timeout, ..
        } => assert_eq!(account_timeout, Some(TIMEOUT)),
        other => panic!("{other:?}"),
    }
    setup
}

/// Does what is due until this time is over since the bootstrap.
fn wait(setup: &mut Setup, time: Duration) {
    let end = START + time;
    for _ in 0..100 {
        match setup.bootstrap.poll_timeout().filter(|at| *at <= end) {
            Some(at) => setup.at(at),
            None => return setup.at(end),
        }
    }
    panic!("it is due again and again");
}

#[test]
fn a_bootstrap_by_itself_deletes_the_account_of_its_server_in_time() {
    let mut setup = done(Config::default(), |bootstrap| bootstrap);
    wait(&mut setup, TIMEOUT - Duration::from_secs(1));
    assert_eq!(setup.bootstrap.poll_event(), None);
    assert_eq!(setup.security.accounts.len(), 2);
    wait(&mut setup, TIMEOUT);
    let Event::AccountPurged { changes, .. } = setup.event() else {
        panic!("it is still there");
    };
    let deleted = BTreeMap::from([(0, Change::Delete)]);
    assert_eq!(changes.of(0), Some(&deleted));
    assert!(setup.security.accounts.keys().eq([&1]));
    assert_eq!(setup.start(), Err(NoAccount));
}

/// With no other protection.
fn keeps_last_account() -> Config {
    Config {
        keep_last_account: true,
        ..Config::default()
    }
}

#[test]
fn an_account_that_stayed_as_the_last_goes_once_there_is_another() {
    for looks_at_once in [true, false] {
        let mut setup = done(keeps_last_account(), |bootstrap| bootstrap);
        let security = setup.security.accounts.remove(&1).unwrap();
        let server = setup.server.accounts.remove(&1).unwrap();
        wait(&mut setup, 5 * TIMEOUT);
        assert_eq!(setup.bootstrap.poll_event(), None);
        // It does not look all the time.
        let next = setup.bootstrap.poll_timeout().unwrap();
        assert!(next > setup.now + TIMEOUT);

        setup.security.accounts.insert(1, security);
        setup.server.accounts.insert(1, server);
        match looks_at_once {
            true => setup.at(setup.now),
            false => setup.at(next),
        }
        assert!(matches!(setup.event(), Event::AccountPurged { .. }));
        assert!(setup.security.accounts.keys().eq([&1]));
        assert_eq!(setup.bootstrap.poll_timeout(), None);
    }
}

#[test]
fn an_account_does_not_go_while_its_server_configures_the_device() {
    let mut setup = done(Config::default(), |bootstrap| bootstrap);
    setup.now += TIMEOUT / 2;
    let mut setup = setup.accepted();
    setup.at(setup.now + TIMEOUT);
    assert_eq!(setup.bootstrap.poll_event(), None);
    assert!(setup.security.accounts.contains_key(&0));
    let offset = [of(3, 14, "+01:00")];
    assert_eq!(setup.write("/3/0/14", &offset), ResponseType::Changed);
    assert_eq!(setup.finish(), ResponseType::Changed);
    assert!(matches!(setup.event(), Event::Finished { .. }));
    // The time begins again.
    let done_at = setup.now;
    setup.at(done_at + TIMEOUT - Duration::from_secs(1));
    assert_eq!(setup.bootstrap.poll_event(), None);
    setup.at(done_at + TIMEOUT);
    assert!(matches!(setup.event(), Event::AccountPurged { .. }));
}

#[test]
fn an_account_that_the_application_has_put_in_the_place_of_the_first_stays() {
    let mut setup = done(Config::default(), |bootstrap| bootstrap);
    let account = setup.security.accounts.remove(&0).unwrap();
    setup.security.accounts.insert(7, account);
    wait(&mut setup, 2 * TIMEOUT);
    assert_eq!(setup.bootstrap.poll_event(), None);
    assert!(setup.security.accounts.contains_key(&7));
    assert_eq!(setup.bootstrap.poll_timeout(), None);
}

#[test]
fn the_account_of_the_bootstrap_server_goes_also_when_it_is_the_last() {
    for (config, stays) in [(Config::default(), false), (keeps_last_account(), true)] {
        let mut setup = done(config, |bootstrap| bootstrap);
        setup.security.accounts.remove(&1);
        setup.server.accounts.clear();
        wait(&mut setup, 2 * TIMEOUT);
        assert_eq!(setup.security.accounts.contains_key(&0), stays);
        let event = setup.bootstrap.poll_event();
        assert_eq!(event.is_none(), stays, "{event:?}");
    }
}

#[test]
fn an_account_goes_while_the_next_attempt_waits_and_then_there_is_none() {
    let mut config = Config::default();
    config.retry.timer = 10 * TIMEOUT;
    let mut setup = done(config, |bootstrap| bootstrap);
    setup.start().unwrap();
    let request = setup.sent();
    setup.receive(&reply(&request, ResponseType::ServiceUnavailable));
    let failed = setup.event();
    let waits = |event| {
        matches!(
            event,
            Event::Failed {
                retry_at: Some(_),
                ..
            }
        )
    };
    assert!(waits(failed));
    wait(&mut setup, TIMEOUT);
    assert!(matches!(setup.event(), Event::AccountPurged { .. }));
    assert!(!setup.bootstrap.is_active());
}

#[test]
fn the_application_can_delete_the_account_itself() {
    let mut setup = done(Config::default(), Bootstrap::leave_account);
    wait(&mut setup, 2 * TIMEOUT);
    assert_eq!(setup.bootstrap.poll_event(), None);
    assert!(setup.security.accounts.contains_key(&0));
}

#[test]
fn the_protections_are_off_and_turned_on_together() {
    let config = Config::default();
    assert!(!config.keep_last_account && !config.only_configurable);
    let config = config.protected();
    assert!(config.keep_last_account && config.only_configurable);
    #[cfg(feature = "access-control")]
    assert!(config.keep_rights && !Config::default().keep_rights);
}
