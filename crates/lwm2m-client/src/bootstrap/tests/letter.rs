//! What a bootstrap server can do by default, as the specification has it, where a setting can keep
//! it from that.

use super::*;
use crate::CanWrite;

const LAMP: u16 = 3311;
const IS_ON: u16 = 5850;
const DIMMER: u16 = 5851;
const HOURS: u16 = 5852;

/// Lamps of an application, which has written nothing for a bootstrap server.
#[derive(Default)]
struct Lamps {
    values: BTreeMap<u16, Values>,
    /// Whether servers can delete one.
    can_delete: bool,
}

const LAMPS: Definition<'static> = Definition::new(
    LAMP,
    &[
        Resource::read_write(IS_ON, ValueType::Boolean).mandatory(),
        Resource::read_write(DIMMER, ValueType::Integer),
        Resource::read(HOURS, ValueType::Integer).mandatory(),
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
        self.values.get_mut(&instance).unwrap().extend(values);
        Ok(())
    }

    fn can_write(&self, values: &BTreeMap<u16, Values>, _: u16) -> CanWrite {
        let too_bright = |values: &Values| values.get(&DIMMER) == Some(&101.into());
        match values.values().any(too_bright) {
            true => CanWrite::No(Error::BadRequest),
            false => CanWrite::Yes,
        }
    }

    fn create(&mut self, new: BTreeMap<u16, Values>, _: &mut Request) -> Result<(), Error> {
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
    let account = SecurityAccount::bootstrap(BOOTSTRAP_URI, Credentials::None);
    let mut setup = Setup::with(config, account);
    let off = Values::from([(IS_ON, false.into()), (DIMMER, 10.into())]);
    let values = lamps.iter().map(|id| (*id, off.clone())).collect();
    setup.more = vec![Box::new(Lamps { values, can_delete })];
    let mut setup = setup.accepted();
    setup.write_server(1, 101);
    setup
}

fn lamp(instance: u16, resource: u16, value: impl Into<Value>) -> Node {
    Node::new(Path::Resource(LAMP, instance, resource), value.into())
}

#[test]
fn an_object_of_the_application_is_written_made_and_deleted() {
    let mut setup = with_lamps(Config::default(), &[0, 1], true);
    // The hours are for the device to say, and the rest counts.
    let on = [lamp(0, IS_ON, true), lamp(0, HOURS, 1)];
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
fn a_delete_of_everything_takes_what_an_application_can_delete() {
    for (can_delete, left) in [(true, &[][..]), (false, &[0, 1])] {
        let mut setup = with_lamps(Config::default(), &[0, 1], can_delete);
        assert_eq!(setup.delete("/"), ResponseType::Deleted);
        setup.write_server(1, 101);
        assert_eq!(setup.finish(), ResponseType::Changed);
        assert_eq!(setup.instances(LAMP), left);
    }
}

#[test]
fn what_an_object_of_the_application_does_not_take_is_not_consistent() {
    for (path, nodes) in [
        // It says so itself.
        ("/3311/0", [lamp(0, DIMMER, 101)]),
        // A new one has to have whether it is on.
        ("/3311/5", [lamp(5, DIMMER, 10)]),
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
    let mut setup = with_lamps(config, &[0], true);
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
fn a_bootstrap_server_sets_the_clock_but_not_what_only_the_device_knows() {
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
    let measured = [of(3304, 5700, 1.5)];
    let refused = setup.write("/3304/0/5700", &measured);
    assert_eq!(refused, ResponseType::BadRequest);
    // Among others it is left out, also when it is mandatory.
    let place = [of(3304, 5750, "attic"), of(3304, 5700, 1.5)];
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
    while let Some(at) = setup.bootstrap.poll_timeout().filter(|at| *at <= end) {
        setup.at(at);
    }
    setup.at(end);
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

#[test]
fn the_account_of_the_bootstrap_server_goes_also_when_it_is_the_last() {
    for (config, stays) in [
        (Config::default(), false),
        (Config::default().protected(), true),
    ] {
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
