mod pipe;

use std::{
    borrow::Cow,
    cell::RefCell,
    fmt::{self, Debug, Formatter},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Once,
    },
    thread,
    time::{Duration, SystemTime},
};

use ciborium::Value;
use ctap_types::ctap2::Operation;
use ctaphid::{
    error::{RequestError, ResponseError},
    HidDevice, HidDeviceInfo,
};
use ctaphid_dispatch::{Channel, Dispatch, Requester, DEFAULT_MESSAGE_SIZE};
use fido_authenticator::{Authenticator, Config, Conforming, FirmwareVersion};
use littlefs2::{const_ram_storage, object_safe::DynFilesystem, path, path::PathBuf};
use rand::{
    distributions::{Distribution, Uniform},
    RngCore as _,
};
use trussed::{
    backend::BackendId,
    platform::{Platform as _, UserInterface},
    store::Store as _,
    types::ui::Status,
    virt::{self, StoreConfig, UptimeOffset},
};
use trussed_core::types::{consent::Level, reboot::To};
use trussed_staging::virt::{BackendIds, Client, Dispatcher};

use crate::webauthn::{Exhaustive, Request};

use pipe::Pipe;

// see: https://github.com/Nitrokey/nitrokey-3-firmware/tree/main/utils/test-certificates/fido
const ATTESTATION_CERT: &[u8] = include_bytes!("../data/fido-cert.der");
const ATTESTATION_KEY: &[u8] = include_bytes!("../data/fido-key.trussed");

static INIT_LOGGER: Once = Once::new();

// The same geometry as the volatile storage of the Nitrokey 3 (8 KiB).
const_ram_storage!(
    name = SmallVolatileStorage,
    erase_value = 0xff,
    read_size = 16,
    write_size = 256,
    cache_size_ty = littlefs2::consts::U256,
    block_size = 256,
    block_count = 8192 / 256,
    lookahead_size_ty = littlefs2::consts::U1,
);

pub fn run_ctaphid<F, T>(f: F) -> T
where
    F: FnOnce(ctaphid::Device<Device>, UptimeOffset) -> T + Send,
    T: Send,
{
    run_ctaphid_with_options(Default::default(), f)
}

pub fn run_ctaphid_with_options<F, T>(options: Options, f: F) -> T
where
    F: FnOnce(ctaphid::Device<Device>, UptimeOffset) -> T + Send,
    T: Send,
{
    INIT_LOGGER.call_once(|| {
        env_logger::init();
    });
    let mut files = options.files;
    files.push((path!("fido/x5c/00").into(), ATTESTATION_CERT.into()));
    files.push((path!("fido/sec/00").into(), ATTESTATION_KEY.into()));
    with_client(
        &files,
        options.small_vfs_files.as_deref(),
        options.user_presence,
        |client, uptime_offset| {
            let config = Config {
                max_msg_size: 0,
                skip_up_timeout: None,
                max_resident_credential_count: options.max_resident_credential_count,
                large_blobs: None,
                nfc_transport: options.nfc_transport,
                ccid_transport: options.ccid_transport,
                firmware_version: options.firmware_version,
                credential_id_version: Some(options.credential_id_version.into()),
                long_touch_for_reset: options.long_touch_for_reset,
                fido2_up_timeout: Some(100),
            };
            let mut authenticator = Authenticator::new(client, Conforming {}, config);

            let channel = Channel::new();
            let (rq, rp) = channel.split().unwrap();

            thread::scope(|s| {
                let stop = Arc::new(AtomicBool::new(false));
                let poller_stop = stop.clone();
                let poller = s.spawn(move || {
                    let mut dispatch = Dispatch::new(rp);
                    while !poller_stop.load(Ordering::Relaxed) {
                        dispatch.poll(&mut [&mut authenticator]);
                        thread::sleep(Duration::from_millis(1));
                    }
                });

                let runner = s.spawn(move || {
                    let device = Device::new(rq);
                    let device = ctaphid::Device::new(device, DeviceInfo).unwrap();
                    f(device, uptime_offset)
                });

                let result = runner.join();
                stop.store(true, Ordering::Relaxed);
                poller.join().unwrap();
                result.unwrap()
            })
        },
        |ifs, vfs| {
            if let Some(inspect_ifs) = options.inspect_ifs {
                inspect_ifs(ifs);
            }
            if let Some(inspect_vfs) = options.inspect_vfs {
                inspect_vfs(vfs);
            }
        },
    )
}

pub fn run_ctap2<F, T>(f: F) -> T
where
    F: FnOnce(Ctap2) -> T + Send,
    T: Send,
{
    run_ctaphid(|device, uptime_offset| {
        f(Ctap2 {
            device,
            uptime_offset,
        })
    })
}

pub fn run_ctap2_with_options<F, T>(options: Options, f: F) -> T
where
    F: FnOnce(Ctap2) -> T + Send,
    T: Send,
{
    run_ctaphid_with_options(options, |device, uptime_offset| {
        f(Ctap2 {
            device,
            uptime_offset,
        })
    })
}

pub type InspectFsFn = Box<dyn Fn(&dyn DynFilesystem)>;

pub struct Options {
    pub files: Vec<(PathBuf, Vec<u8>)>,
    /// If set, use a small volatile filesystem that already contains the given files, e. g. to
    /// simulate the keys stored by other applications.
    pub small_vfs_files: Option<Vec<(PathBuf, Vec<u8>)>>,
    pub max_resident_credential_count: Option<u32>,
    pub nfc_transport: bool,
    pub ccid_transport: bool,
    /// The value to return from the `UserInterface` implementation for user presence checks
    /// (default: `Level::Normal`).
    pub user_presence: Level,
    /// Sets `Config::long_touch_for_reset` (default `true`).
    pub long_touch_for_reset: bool,
    pub credential_id_version: CredentialIdVersion,
    pub firmware_version: Option<FirmwareVersion>,
    pub inspect_ifs: Option<InspectFsFn>,
    /// Inspect the volatile filesystem after the run (e.g. to assert that a
    /// non-resident operation left no orphaned key).
    pub inspect_vfs: Option<InspectFsFn>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            files: Vec::new(),
            small_vfs_files: None,
            max_resident_credential_count: None,
            nfc_transport: false,
            ccid_transport: false,
            user_presence: Level::Normal,
            long_touch_for_reset: true,
            credential_id_version: CredentialIdVersion::V1,
            firmware_version: Some(FirmwareVersion::new(0)),
            inspect_ifs: None,
            inspect_vfs: None,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub enum CredentialIdVersion {
    V1,
    #[cfg(feature = "credential-id-format-v2")]
    V2,
}

impl Exhaustive for CredentialIdVersion {
    fn iter_exhaustive() -> impl Iterator<Item = Self> + Clone {
        [
            Self::V1,
            #[cfg(feature = "credential-id-format-v2")]
            Self::V2,
        ]
        .into_iter()
    }
}

impl From<CredentialIdVersion> for fido_authenticator::credential::CredentialIdVersion {
    fn from(version: CredentialIdVersion) -> Self {
        match version {
            CredentialIdVersion::V1 => Self::V1,
            #[cfg(feature = "credential-id-format-v2")]
            CredentialIdVersion::V2 => Self::V2,
        }
    }
}

/// User interface that returns a static value for the user presence check.
struct TestUI {
    user_presence: Level,
}

impl UserInterface for TestUI {
    fn check_user_presence(&mut self) -> Level {
        self.user_presence
    }

    fn set_status(&mut self, _status: Status) {}

    fn refresh(&mut self) {}

    fn uptime(&mut self) -> Duration {
        unimplemented!();
    }

    fn reboot(&mut self, _to: To) -> ! {
        unimplemented!();
    }

    fn wink(&mut self, _duration: Duration) {
        unimplemented!();
    }
}

pub struct Ctap2<'a> {
    device: ctaphid::Device<Device<'a>>,
    uptime_offset: UptimeOffset,
}

impl Ctap2<'_> {
    /// Send a raw CTAP1 (U2F) APDU and return the response body / SW
    /// status. Used by tests that need to verify CTAP1-level behaviour
    /// from within a CTAP2 test setup (e.g. the `alwaysUv` § 7.2.4
    /// "disable U2F" path, where toggling `alwaysUv` requires CTAP2 but
    /// the side effect is observable on the U2F dispatch).
    pub fn ctap1(&self, apdu: &[u8]) -> Result<Vec<u8>, u16> {
        let mut response = self.device.ctap1(apdu).unwrap();
        let low = response.pop().unwrap();
        let high = response.pop().unwrap();
        let status = u16::from_be_bytes([high, low]);
        if status == 0x9000 {
            Ok(response)
        } else {
            Err(status)
        }
    }

    pub fn uptime_offset(&self) -> &UptimeOffset {
        &self.uptime_offset
    }

    pub fn exec<R: Request>(&self, request: R) -> Result<R::Reply, Ctap2Error> {
        let operation = Operation::try_from(R::COMMAND)
            .map(|op| format!("{op:?}"))
            .unwrap_or_else(|_| "?".to_owned());
        log::info!("Executing command {:#x} ({})", R::COMMAND, operation);
        let request = request.into();
        log::debug!("Sending request {request:?}");
        let mut serialized = Vec::new();
        ciborium::into_writer(&request, &mut serialized).unwrap();
        let reply = self
            .device
            .ctap2(R::COMMAND, &serialized)
            .map_err(|err| match err {
                ctaphid::error::Error::CommandError(ctaphid::error::CommandError::CborError(
                    value,
                )) => {
                    log::warn!("Received CTAP2 error {value:#x}");
                    Ctap2Error(value)
                }
                err => panic!("failed to execute CTAP2 command: {err:?}"),
            })?;
        let value: Value = if reply.is_empty() {
            Value::Map(Vec::new())
        } else {
            ciborium::from_reader(reply.as_slice()).unwrap()
        };
        log::debug!("Received reply {value:?}");
        Ok(value.into())
    }
}

#[derive(PartialEq)]
pub struct Ctap2Error(pub u8);

impl Debug for Ctap2Error {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Ctap2Error")
            .field(&format_args!("{:#x}", self.0))
            .finish()
    }
}

#[derive(Debug)]
pub struct DeviceInfo;

impl HidDeviceInfo for DeviceInfo {
    fn vendor_id(&self) -> u16 {
        0x20a0
    }

    fn product_id(&self) -> u16 {
        0x42b2
    }

    fn path(&self) -> Cow<'_, str> {
        "test".into()
    }
}

pub struct Device<'a>(RefCell<Pipe<'a, DEFAULT_MESSAGE_SIZE>>);

impl<'a> Device<'a> {
    fn new(requester: Requester<'a, DEFAULT_MESSAGE_SIZE>) -> Self {
        Self(RefCell::new(Pipe::new(requester)))
    }
}

impl HidDevice for Device<'_> {
    type Info = DeviceInfo;

    fn send(&self, data: &[u8]) -> Result<(), RequestError> {
        self.0.borrow_mut().push(data);
        Ok(())
    }

    fn receive<'a>(
        &self,
        buffer: &'a mut [u8],
        timeout: Option<Duration>,
    ) -> Result<&'a [u8], ResponseError> {
        let start = SystemTime::now();

        loop {
            if let Some(timeout) = timeout {
                let elapsed = start.elapsed().unwrap();
                if elapsed >= timeout {
                    return Err(ResponseError::Timeout);
                }
            }

            if let Some(response) = self.0.borrow_mut().pop() {
                return if buffer.len() >= response.len() {
                    log::info!("received response: {} bytes", response.len());
                    buffer[..response.len()].copy_from_slice(&response);
                    Ok(&buffer[..response.len()])
                } else {
                    Err(ResponseError::PacketReceivingFailed(
                        "invalid buffer size".into(),
                    ))
                };
            }

            thread::sleep(Duration::from_millis(1));
        }
    }
}

fn with_client<F, F2, T>(
    files: &[(PathBuf, Vec<u8>)],
    small_vfs_files: Option<&[(PathBuf, Vec<u8>)]>,
    user_presence: Level,
    f: F,
    inspect: F2,
) -> T
where
    F: FnOnce(Client, UptimeOffset) -> T,
    F2: FnOnce(&dyn DynFilesystem, &dyn DynFilesystem),
{
    let mut store_config = StoreConfig::ram();
    if small_vfs_files.is_some() {
        store_config.volatile.storage = Box::new(SmallVolatileStorage::new());
    }
    virt::with_platform(store_config, |mut platform| {
        let uptime_offset = platform.user_interface().uptime_offset();
        let ui: Box<dyn UserInterface + Send + Sync + 'static> = Box::new(TestUI { user_presence });
        platform.user_interface().set_inner(ui);
        // virt always uses the same seed -- request some random bytes to reach a somewhat random
        // state
        let uniform = Uniform::from(0..64);
        let n = uniform.sample(&mut rand::thread_rng());
        for _ in 0..n {
            platform.rng().next_u32();
        }

        let store = platform.store();
        let ifs = store.ifs();

        for (path, content) in files {
            if let Some(dir) = path.parent() {
                ifs.create_dir_all(&dir).unwrap();
            }
            ifs.write(path, content).unwrap();
        }
        for (path, content) in small_vfs_files.unwrap_or_default() {
            if let Some(dir) = path.parent() {
                store.vfs().create_dir_all(&dir).unwrap();
            }
            store.vfs().write(path, content).unwrap();
        }

        let result = platform.run_client_with_backends(
            "fido",
            Dispatcher::default(),
            &[
                BackendId::Custom(BackendIds::StagingBackend),
                BackendId::Core,
            ],
            |client| f(client, uptime_offset),
        );

        inspect(ifs, store.vfs());

        result
    })
}
