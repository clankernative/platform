use super::*;
use crate::security_epoch::native_enrollment::issuer_costs::HashCosts;
use crate::security_epoch::native_enrollment::{
    channel::Channel,
    process::SelfSnapshot,
    protocol::{self, IssuerData, KeyOwner, Packet},
};
use std::process::{Child, Command, Stdio};

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn certificate(
    root: &KeyOwner,
    policy: &EnrollmentPolicy,
    data: super::super::protocol::ProcessData,
    nonce: Digest,
) -> IssuerCertificate {
    let data = IssuerData {
        policy: policy.digest().unwrap(),
        root_version: policy.root.version.clone(),
        nonce,
        public_key: KeyOwner::generate().unwrap().public(),
        process: data.clone(),
        provisioner: data,
    };
    IssuerCertificate {
        signature: root.sign("issuer-birth", &data).unwrap(),
        data,
    }
}

#[test]
fn actual_message_receipt_requires_root_binding_and_never_recovers_after_mismatch() {
    let code = Digest::new(&std::fs::read("/proc/self/exe").unwrap());
    let mut acquisition = NativeAcquisition::begin(5).unwrap();
    let root = KeyOwner::generate().unwrap();
    let mut policy = crate::security_epoch::native_enrollment::tests::policy(&root);
    policy.provisioner_code = code.clone();
    policy.issuer_code = code.clone();
    let current = SelfSnapshot::acquire(&code, &mut acquisition, &HashCosts::disabled()).unwrap();
    let certificate = certificate(
        &root,
        &policy,
        current.data,
        protocol::nonce("receipt-test").unwrap(),
    );
    let (mut channel, sender) = Channel::pair(&mut acquisition).unwrap();
    let bytes = serde_json::to_vec(&Packet::BirthGrant {
        certificate: certificate.clone(),
    })
    .unwrap();
    rustix::net::send(&sender, &bytes, rustix::net::SendFlags::DONTWAIT).unwrap();
    let (_, mut unbound) = channel.receive_issuer(&mut acquisition).unwrap();
    assert!(unbound.check_live(&mut acquisition).is_err());
    let mut later = NativeAcquisition::begin(5).unwrap();
    assert!(unbound.bind(&certificate, &policy, &mut later).is_err());
    let mut acquisition = NativeAcquisition::begin(5).unwrap();
    rustix::net::send(&sender, &bytes, rustix::net::SendFlags::DONTWAIT).unwrap();
    let (_, mut receipt) = channel.receive_issuer(&mut acquisition).unwrap();
    let mut wrong = certificate.clone();
    wrong.data.process.process += 1;
    wrong.signature = root.sign("issuer-birth", &wrong.data).unwrap();
    assert!(receipt.bind(&wrong, &policy, &mut acquisition).is_err());
    let mut later = NativeAcquisition::begin(5).unwrap();
    assert!(receipt.bind(&certificate, &policy, &mut later).is_err());
}

// Actual kernel-message resources and a test-root comparison certificate only.
// No EnrolledProcessRoleOwner, source, requester or accepting grant is created.
fn actual_test_receipt(
    acquisition: &mut NativeAcquisition,
    bound: bool,
) -> (KeyOwner, EnrollmentPolicy, IssuerCertificate, IssuerReceipt) {
    let code = Digest::new(&std::fs::read("/proc/self/exe").unwrap());
    let root = KeyOwner::generate().unwrap();
    let mut policy = crate::security_epoch::native_enrollment::tests::policy(&root);
    policy.provisioner_code = code.clone();
    policy.issuer_code = code.clone();
    let current = SelfSnapshot::acquire(&code, acquisition, &HashCosts::disabled()).unwrap();
    let certificate = certificate(
        &root,
        &policy,
        current.data,
        protocol::nonce("borrowed-issuer-packet-test").unwrap(),
    );
    let (mut channel, sender) = Channel::pair(acquisition).unwrap();
    let bytes = serde_json::to_vec(&Packet::BirthGrant {
        certificate: certificate.clone(),
    })
    .unwrap();
    rustix::net::send(&sender, &bytes, rustix::net::SendFlags::DONTWAIT).unwrap();
    let (_, mut receipt) = channel.receive_issuer(acquisition).unwrap();
    if bound {
        receipt.bind(&certificate, &policy, acquisition).unwrap();
    }
    (root, policy, certificate, receipt)
}

fn actual_retained_packet() -> ReceivedPidfdPacket {
    use rustix::net::{self, AddressFamily, SocketFlags, SocketType};
    let (receiver, sender) = net::socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    )
    .unwrap();
    let receiver = File::from(receiver);
    crate::security_epoch::native_enrollment::channel::configure(&receiver).unwrap();
    assert_eq!(
        net::send(
            &sender,
            b"x",
            net::SendFlags::DONTWAIT | net::SendFlags::NOSIGNAL
        )
        .unwrap(),
        1
    );
    let mut attempt = net::PidfdReceiveAttempt::new();
    let mut bytes = [0; 1];
    attempt
        .receive_once(
            &receiver,
            &mut [std::io::IoSliceMut::new(&mut bytes)],
            net::PidfdReceiveProfile::NoRights,
        )
        .unwrap();
    let Some(net::ReceivedPidfdTransferPacket::NoRights(packet)) = attempt.take_validated_data()
    else {
        panic!("expected actual retained NoRights packet");
    };
    packet
}

#[test]
#[ignore = "private actual child sender for the isolated borrowed-actor kernel case"]
fn borrowed_actor_child_sender() {
    assert_eq!(
        rustix::net::send(
            std::io::stdin().as_fd(),
            b"x",
            rustix::net::SendFlags::DONTWAIT | rustix::net::SendFlags::NOSIGNAL
        )
        .unwrap(),
        1
    );
    loop {
        std::thread::park();
    }
}

fn actual_foreign_packet(original: &mut NativeAcquisition) -> (ChildGuard, ReceivedPidfdPacket) {
    use rustix::net::{self, AddressFamily, SocketFlags, SocketType};
    let (receiver, sender) = net::socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    )
    .unwrap();
    let receiver = File::from(receiver);
    crate::security_epoch::native_enrollment::channel::configure(&receiver).unwrap();
    // Stdio's owned socket handoff needs no raw-FD reconstruction or cleared
    // CLOEXEC interval. No credential or environment is passed to the child.
    let child=ChildGuard(Command::new(std::env::current_exe().unwrap()).env_clear()
        .args(["--exact","security_epoch::native_enrollment::issuer_peer::tests::borrowed_actor_child_sender",
            "--ignored","--nocapture","--test-threads=1"])
        .stdin(Stdio::from(sender)).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap());
    crate::security_epoch::native_enrollment::channel::wait(
        &receiver,
        rustix::event::PollFlags::IN,
        original,
    )
    .unwrap();
    let mut attempt = rustix::net::PidfdReceiveAttempt::new();
    let mut bytes = [0; 1];
    attempt
        .receive_once(
            &receiver,
            &mut [std::io::IoSliceMut::new(&mut bytes)],
            net::PidfdReceiveProfile::NoRights,
        )
        .unwrap();
    let Some(net::ReceivedPidfdTransferPacket::NoRights(packet)) = attempt.take_validated_data()
    else {
        panic!("expected actual foreign NoRights packet");
    };
    (child, packet)
}

fn assert_retained_refusal(
    receipt: &mut IssuerReceipt,
    packet: &ReceivedPidfdPacket,
    certificate: &IssuerCertificate,
    policy: &EnrollmentPolicy,
    original: &mut NativeAcquisition,
    reason: &str,
) {
    let error = receipt
        .check_retained_packet(packet, certificate, policy, original)
        .unwrap_err();
    assert_eq!(error.to_string(), reason);
    assert!(receipt.refused);
    assert!(rustix::io::fcntl_getfd(&packet.process).is_ok());
    let mut later = NativeAcquisition::begin(5).unwrap();
    assert!(
        receipt
            .check_retained_packet(packet, certificate, policy, &mut later)
            .is_err()
    );
    assert!(rustix::io::fcntl_getfd(&packet.process).is_ok());
}

#[test]
fn actual_borrowed_actor_refusal_cuts_keep_every_packet_and_cannot_recover() {
    const CASE: &str = "security_epoch::native_enrollment::issuer_peer::tests::actual_borrowed_actor_refusal_cuts_keep_every_packet_and_cannot_recover";
    const MARKER: &str = "DAY2_BORROWED_ACTOR_SINGLETON";
    if std::env::var_os(MARKER).as_deref() != Some(std::ffi::OsStr::new(CASE)) {
        // No test descriptors exist until AFTER this singleton exec. In
        // particular the actual CLOEXEC mutation cannot leak to another test's
        // concurrent process spawn in the outer parallel test harness.
        let output = Command::new(std::env::current_exe().unwrap())
            .env_clear()
            .env(MARKER, CASE)
            .args(["--exact", CASE, "--nocapture", "--test-threads=1"])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "isolated borrowed-actor cuts failed"
        );
        let stdout = std::str::from_utf8(&output.stdout).unwrap();
        assert_eq!(
            stdout
                .lines()
                .filter(|line| *line == format!("test {CASE} ... ok"))
                .count(),
            1
        );
        assert!(stdout.contains("1 passed; 0 failed; 0 ignored"));
        return;
    }
    {
        let mut original = NativeAcquisition::begin(5).unwrap();
        let (_, policy, certificate, mut receipt) = actual_test_receipt(&mut original, true);
        let (_child, packet) = actual_foreign_packet(&mut original);
        assert_retained_refusal(
            &mut receipt,
            &packet,
            &certificate,
            &policy,
            &mut original,
            "native_enrollment_issuer_sender_changed",
        );
    }
    {
        let mut original = NativeAcquisition::begin(5).unwrap();
        let (_, policy, certificate, mut receipt) = actual_test_receipt(&mut original, true);
        let mut packet = actual_retained_packet();
        // Negative metadata perturbation on a REAL retained packet; not a
        // qualification of actual cross-namespace PID invisibility.
        packet.credentials.process = rustix::net::KernelPidVisibility::NotVisible;
        assert_retained_refusal(
            &mut receipt,
            &packet,
            &certificate,
            &policy,
            &mut original,
            "native_enrollment_issuer_pid_not_visible",
        );
    }
    {
        let mut original = NativeAcquisition::begin(5).unwrap();
        let (_, policy, certificate, mut receipt) = actual_test_receipt(&mut original, true);
        let packet = actual_retained_packet();
        rustix::io::fcntl_setfd(&packet.process, rustix::io::FdFlags::empty()).unwrap();
        assert_retained_refusal(
            &mut receipt,
            &packet,
            &certificate,
            &policy,
            &mut original,
            "native_enrollment_issuer_packet_not_cloexec",
        );
        rustix::io::fcntl_setfd(&packet.process, rustix::io::FdFlags::CLOEXEC).unwrap();
    }
    {
        let mut original = NativeAcquisition::begin(5).unwrap();
        let (mut child, packet) = actual_foreign_packet(&mut original);
        child.0.kill().unwrap();
        child.0.wait().unwrap();
        let error = process::live_borrowed(packet.process.as_fd(), &mut original).unwrap_err();
        assert_eq!(error.to_string(), "native_enrollment_process_exited");
        assert!(rustix::io::fcntl_getfd(&packet.process).is_ok());
    }
}

#[test]
fn retained_actor_method_keeps_the_actual_borrowed_liveness_call() {
    use quote::ToTokens;
    use syn::visit::Visit;
    fn guarded(source: &str) -> bool {
        let file = syn::parse_file(source).unwrap();
        let method = file
            .items
            .iter()
            .filter_map(|i| match i {
                syn::Item::Impl(i) => Some(i),
                _ => None,
            })
            .filter(|i| i.self_ty.to_token_stream().to_string() == "IssuerReceipt")
            .flat_map(|i| i.items.iter())
            .find_map(|i| match i {
                syn::ImplItem::Fn(f) if f.sig.ident == "check_retained_packet" => Some(f),
                _ => None,
            })
            .unwrap();
        #[derive(Default)]
        struct Calls(Vec<String>);
        impl<'ast> Visit<'ast> for Calls {
            fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
                self.0.push(node.to_token_stream().to_string());
                syn::visit::visit_expr_call(self, node);
            }
        }
        let mut calls = Calls::default();
        calls.visit_block(&method.block);
        calls
            .0
            .iter()
            .filter(|s| {
                *s == "process :: live_borrowed (packet . process . as_fd () , acquisition)"
            })
            .count()
            == 1
    }
    let source = include_str!("../issuer_peer.rs");
    assert!(guarded(source));
    let call = "process::live_borrowed(packet.process.as_fd(), acquisition)";
    assert_eq!(source.matches(call).count(), 1);
    assert!(!guarded(&source.replacen(call, "Ok(())", 1)));
}

#[test]
fn actual_already_bound_receipt_checks_borrowed_packet_without_consuming_it() {
    let mut original = NativeAcquisition::begin(5).unwrap();
    let (_, policy, certificate, mut receipt) = actual_test_receipt(&mut original, true);
    let packet = actual_retained_packet();
    let original_fd = std::os::fd::AsRawFd::as_raw_fd(&packet.process);
    receipt
        .check_retained_packet(&packet, &certificate, &policy, &mut original)
        .unwrap();
    assert_eq!(
        std::os::fd::AsRawFd::as_raw_fd(&packet.process),
        original_fd
    );
    assert!(
        rustix::io::fcntl_getfd(&packet.process)
            .unwrap()
            .contains(rustix::io::FdFlags::CLOEXEC)
    );
    receipt.check_live(&mut original).unwrap();
}

#[test]
fn actual_borrowed_packet_check_cannot_first_bind_an_unbound_receipt() {
    let mut original = NativeAcquisition::begin(5).unwrap();
    let (_, policy, certificate, mut receipt) = actual_test_receipt(&mut original, false);
    let packet = actual_retained_packet();
    assert!(receipt.certificate.is_none());
    assert!(
        receipt
            .check_retained_packet(&packet, &certificate, &policy, &mut original)
            .is_err()
    );
    assert!(receipt.certificate.is_none());
    assert!(rustix::io::fcntl_getfd(&packet.process).is_ok());
    let mut later = NativeAcquisition::begin(5).unwrap();
    assert!(receipt.bind(&certificate, &policy, &mut later).is_err());
}

#[test]
fn actual_changed_whole_certificate_refuses_keeps_packet_and_cannot_recover() {
    let mut original = NativeAcquisition::begin(5).unwrap();
    let (root, policy, certificate, mut receipt) = actual_test_receipt(&mut original, true);
    let packet = actual_retained_packet();
    let held = receipt.certificate.clone();
    let mut changed = certificate.clone();
    changed.data.nonce = protocol::nonce("different-whole-issuer-certificate").unwrap();
    changed.signature = root.sign("issuer-birth", &changed.data).unwrap();
    assert_eq!(changed.data.public_key, certificate.data.public_key);
    assert!(
        receipt
            .check_retained_packet(&packet, &changed, &policy, &mut original)
            .is_err()
    );
    assert_eq!(receipt.certificate, held);
    assert!(rustix::io::fcntl_getfd(&packet.process).is_ok());
    let mut later = NativeAcquisition::begin(5).unwrap();
    assert!(
        receipt
            .check_retained_packet(&packet, &certificate, &policy, &mut later)
            .is_err()
    );
    assert_eq!(receipt.certificate, held);
    assert!(rustix::io::fcntl_getfd(&packet.process).is_ok());
}

#[test]
#[ignore = "native subprocess helper invoked by unprivileged_client_receives_root_issuer_without_ptrace"]
fn unprivileged_client() {
    let mut acquisition = NativeAcquisition::begin(5).unwrap();
    assert_eq!(rustix::process::geteuid().as_raw(), 10001);
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    assert!(
        status
            .lines()
            .any(|line| line == "CapEff:\t0000000000000000")
    );
    let bytes = std::env::var("DAY2_ISSUER_RECEIPT_TEST_POLICY").unwrap();
    let policy: EnrollmentPolicy = crate::json::decode(bytes.as_bytes()).unwrap();
    let mut current = SelfSnapshot::acquire(
        &policy.issuer_code,
        &mut acquisition,
        &HashCosts::disabled(),
    )
    .unwrap();
    let request = protocol::nonce("cross-uid-issuer").unwrap();
    let mut channel = Channel::startup(&mut acquisition).unwrap();
    channel
        .send(
            &Packet::BirthChallenge {
                policy: policy.digest().unwrap(),
                nonce: request.clone(),
            },
            &mut acquisition,
        )
        .unwrap();
    let (packet, mut receipt) = channel.receive_issuer(&mut acquisition).unwrap();
    let Packet::BirthGrant { certificate } = packet else {
        panic!("receipt order")
    };
    assert_eq!(certificate.data.nonce, request);
    certificate.verify(&policy).unwrap();
    // Demonstrate why measuring the privileged issuer from the client would
    // require extra privilege. This receipt never performs that open.
    let error = std::fs::File::open(format!("/proc/{}/exe", certificate.data.process.process))
        .err()
        .unwrap();
    assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    super::super::runtime::require_common(&current.data, &certificate.data.process).unwrap();
    receipt
        .bind(&certificate, &policy, &mut acquisition)
        .unwrap();
    receipt.check_live(&mut acquisition).unwrap();
    current.check(&mut acquisition).unwrap();
    channel
        .send(
            &Packet::BirthChallenge {
                policy: policy.digest().unwrap(),
                nonce: request,
            },
            &mut acquisition,
        )
        .unwrap();
    loop {
        std::thread::park();
    }
}

#[test]
#[ignore = "requires isolated root-owned Linux fixture for cross-UID process launch; run exact test explicitly"]
fn unprivileged_client_receives_root_issuer_without_ptrace() {
    use std::os::unix::process::CommandExt;
    assert_eq!(rustix::process::geteuid().as_raw(), 0);
    let code = Digest::new(&std::fs::read("/proc/self/exe").unwrap());
    let mut acquisition = NativeAcquisition::begin(5).unwrap();
    let root = KeyOwner::generate().unwrap();
    let mut policy = crate::security_epoch::native_enrollment::tests::policy(&root);
    policy.provisioner_code = code.clone();
    policy.issuer_code = code.clone();
    let current = SelfSnapshot::acquire(&code, &mut acquisition, &HashCosts::disabled()).unwrap();
    let (mut channel, child_socket) = Channel::pair(&mut acquisition).unwrap();
    let child = ChildGuard(
        Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "security_epoch::native_enrollment::issuer_peer::tests::unprivileged_client",
                "--ignored",
                "--nocapture",
            ])
            .env(
                "DAY2_ISSUER_RECEIPT_TEST_POLICY",
                serde_json::to_string(&policy).unwrap(),
            )
            .uid(10001)
            .gid(10001)
            .stdin(Stdio::from(child_socket))
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    );
    let (packet, received) = channel.receive_issuer(&mut acquisition).unwrap();
    assert_eq!(received.kernel_process, child.0.id());
    let Packet::BirthChallenge {
        policy: selected,
        nonce,
    } = packet
    else {
        panic!("receipt order")
    };
    assert_eq!(selected, policy.digest().unwrap());
    let certificate = certificate(&root, &policy, current.data, nonce.clone());
    channel
        .send(&Packet::BirthGrant { certificate }, &mut acquisition)
        .unwrap();
    let (packet, _) = channel.receive_issuer(&mut acquisition).unwrap();
    assert!(matches!(packet, Packet::BirthChallenge {nonce: value, ..} if value == nonce));
}
