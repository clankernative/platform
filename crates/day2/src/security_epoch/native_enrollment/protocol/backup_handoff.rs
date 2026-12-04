//! Fixed pending/recipient/ACK comparison DATA. This module owns no socket,
//! process, native original, source, completion page or upload permission.
//! Successful decoding/signature comparison never constructs those owners.
use super::{EnrollmentPolicy, IssuerCertificate, decode_key, verify};
use anyhow::{Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use day2_capabilities::Digest;
use serde::{Deserialize, Serialize};

// The capture's Pending and ACK JSON remain bounded by 1024. The distinct issuer reply adds
// one fixed public 368-byte page envelope and framing outside that same JSON
// bound; no generic packet/right/serving ceiling is widened. This DATA proves
// neither actual page custody nor successful future issuer/native posts.
// Shared fixed DATA bound for the native receiver and this same strict codec.
pub(in crate::security_epoch::native_enrollment) const MAX_DATA_BYTES: usize = 1024;
const CAPTURE_MAGIC: &[u8; 16] = b"DAY2BACKUPTAKE\0\0";
const IMAGE_BYTES: usize = 96;
const CAPTURE_PREFIX_BYTES: usize = CAPTURE_MAGIC.len() + IMAGE_BYTES + 4;
pub(in crate::security_epoch::native_enrollment) const MAX_CAPTURE_BYTES: usize =
    CAPTURE_PREFIX_BYTES + MAX_DATA_BYTES;
pub(in crate::security_epoch::native_enrollment) const PENDING_PURPOSE: &str =
    "scheduled-backup-pending-completion-v1";
pub(in crate::security_epoch::native_enrollment) const COMPARISON_PURPOSE: &str =
    "scheduled-backup-issuer-settlement-v1";
const ISSUER_REPLY_MAGIC: &[u8; 16] = b"DAY2ISSUERREPLY\x01";
const ISSUER_REPLY_PREFIX: usize = ISSUER_REPLY_MAGIC.len() + day2_completion_page::FRAME_BYTES + 4;
const MAX_ISSUER_REPLY_BYTES: usize = ISSUER_REPLY_PREFIX + MAX_DATA_BYTES;

pub(in crate::security_epoch::native_enrollment) const CONTROLLER_OFFER_PURPOSE: &str =
    "scheduled-backup-controller-offer-key-binding-v1";
// The full public key lineage is separate from the small logical Offer. This
// does not widen the generic enrollment frame or any capture/response bound.
pub(in crate::security_epoch::native_enrollment) const MAX_CONTROLLER_OFFER_BYTES: usize =
    super::MAX_PACKET;

/// Comparison only. Each value is produced from an already retained actual
/// root under the same original; parsed values supply no process authority.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub(in crate::security_epoch::native_enrollment) struct ControllerRootData {
    pub controller_self: super::PidfsComparisonData,
    pub hello_message: super::PidfsComparisonData,
    pub hello_connection: super::PidfsComparisonData,
}

impl ControllerRootData {
    pub(in crate::security_epoch::native_enrollment) fn validate_data(&self) -> Result<()> {
        self.controller_self.validate_data()?;
        self.hello_message.validate_data()?;
        self.hello_connection.validate_data()?;
        ensure!(
            self.hello_message == self.hello_connection
                && self.controller_self.boot == self.hello_message.boot,
            "backup_offer_root_comparison_changed"
        );
        Ok(())
    }
}

impl<'de> Deserialize<'de> for ControllerRootData {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        struct MapOnly;
        impl<'de> serde::de::Visitor<'de> for MapOnly {
            type Value = ControllerRootData;
            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a Controller root comparison map")
            }
            fn visit_map<M: serde::de::MapAccess<'de>>(
                self,
                map: M,
            ) -> std::result::Result<Self::Value, M::Error> {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Wire {
                    controller_self: super::PidfsComparisonData,
                    hello_message: super::PidfsComparisonData,
                    hello_connection: super::PidfsComparisonData,
                }
                let wire = Wire::deserialize(serde::de::value::MapAccessDeserializer::new(map))?;
                let data = ControllerRootData {
                    controller_self: wire.controller_self,
                    hello_message: wire.hello_message,
                    hello_connection: wire.hello_connection,
                };
                data.validate_data().map_err(|_| {
                    serde::de::Error::custom("backup_offer_root_comparison_changed")
                })?;
                Ok(data)
            }
        }
        deserializer.deserialize_map(MapOnly)
    }
}

/// Fixed nonescaping loan output. This holds DATA only, never a descriptor,
/// current original, role, signer, accepting requester or receiving grant.
pub(in crate::security_epoch::native_enrollment) struct PreparedControllerOfferData {
    pub offer: crate::security_epoch::scheduled_backup::requester::SubmitOfferData,
    pub roots: ControllerRootData,
}

/// Public key-lineage and fresh comparison DATA from the fixed Controller
/// producer. The admission is historical key attribution, NOT a fresh stage,
/// physical peer check, recipient, protected CREATE or source permission.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::security_epoch::native_enrollment) struct ControllerOfferData {
    pub offer: crate::security_epoch::scheduled_backup::requester::SubmitOfferData,
    pub roots: ControllerRootData,
    pub certificate: IssuerCertificate,
    pub controller_admission: super::SignedStage,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "ControllerOfferWire", into = "ControllerOfferWire")]
pub(in crate::security_epoch::native_enrollment) struct SignedControllerOfferData {
    pub data: ControllerOfferData,
    pub signature: String,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
enum ControllerOfferWire {
    #[serde(rename = "signed_backup_controller_offer_v1")]
    Offer {
        data: ControllerOfferData,
        signature: String,
    },
}

impl From<SignedControllerOfferData> for ControllerOfferWire {
    fn from(value: SignedControllerOfferData) -> Self {
        let SignedControllerOfferData { data, signature } = value;
        Self::Offer { data, signature }
    }
}

impl From<ControllerOfferWire> for SignedControllerOfferData {
    fn from(value: ControllerOfferWire) -> Self {
        let ControllerOfferWire::Offer { data, signature } = value;
        Self { data, signature }
    }
}

impl SignedControllerOfferData {
    pub(in crate::security_epoch::native_enrollment) fn encode_data(&self) -> Result<Vec<u8>> {
        self.data.roots.validate_data()?;
        ensure!(self.signature.len() == 86, "backup_offer_signature_data");
        ensure!(
            self.data.offer.requester_nonce != self.data.offer.controller_nonce,
            "backup_offer_reflected_nonce"
        );
        ensure!(
            serde_json::to_vec(&self.data.offer)?.len()
                <= crate::security_epoch::scheduled_backup::requester::MAX_OFFER_BYTES,
            "backup_offer_bound"
        );
        let bytes = serde_json::to_vec(self)?;
        ensure!(
            bytes.len() <= MAX_CONTROLLER_OFFER_BYTES,
            "backup_offer_proof_bound"
        );
        Ok(bytes)
    }

    /// Comparison only under an independently selected policy and nonce.
    /// Callers cannot use this to construct an owner or select trust from this
    /// reply. In particular this does not authenticate the Job's receiving
    /// endpoint, defeat a relay, or grant permission to forward private rights.
    pub(in crate::security_epoch::native_enrollment) fn verify_key_lineage_data(
        &self,
        policy: &EnrollmentPolicy,
        expected_nonce: &Digest,
    ) -> Result<()> {
        self.data.roots.validate_data()?;
        self.data.certificate.verify(policy)?;
        let admission = &self.data.controller_admission;
        let issuer = self.data.certificate.digest()?;
        admission
            .data
            .purpose
            .require_role(super::NativeRole::EpochController)?;
        let historical_span = admission
            .data
            .deadline_ns
            .checked_sub(admission.data.origin_ns)
            .ok_or_else(|| anyhow::anyhow!("backup_offer_key_lineage_changed"))?;
        ensure!(
            policy.scheduled_backup.is_some()
                && self.data.roots.controller_self.boot == admission.data.runtime.boot
                && admission.data.issuer == issuer
                && admission.data.policy == policy.digest()?
                && admission.data.role == super::NativeRole::EpochController
                && historical_span > 0
                && u128::from(historical_span) <= admission.data.purpose.limit().as_nanos()
                && admission.data.process.code == *policy.code(super::NativeRole::EpochController)
                && self.data.offer.issuer == issuer
                && &self.data.offer.requester_nonce == expected_nonce
                && self.data.offer.requester_nonce != self.data.offer.controller_nonce
                && self.data.offer.controller
                    == Digest::of(&(
                        "day2-scheduled-backup-controller-v1",
                        &admission.data.public_key,
                        &admission.data.process,
                    ))?,
            "backup_offer_key_lineage_changed"
        );
        verify(
            &self.data.certificate.data.public_key,
            "role-stage",
            &admission.data,
            &admission.signature,
        )?;
        verify(
            &admission.data.public_key,
            CONTROLLER_OFFER_PURPOSE,
            &self.data,
            &self.signature,
        )
    }
}

pub(in crate::security_epoch::native_enrollment) fn decode_controller_offer_data(
    bytes: &[u8],
) -> Result<SignedControllerOfferData> {
    ensure!(
        !bytes.is_empty() && bytes.len() <= MAX_CONTROLLER_OFFER_BYTES,
        "backup_offer_proof_bound"
    );
    let value: serde_json::Value =
        crate::json::decode(bytes).map_err(|_| anyhow::anyhow!("backup_offer_proof_wire"))?;
    for path in [
        &[][..],
        &["data"][..],
        &["data", "offer"][..],
        &["data", "roots"][..],
        &["data", "roots", "controller_self"][..],
        &["data", "roots", "hello_message"][..],
        &["data", "roots", "hello_connection"][..],
        &["data", "certificate"][..],
        &["data", "certificate", "data"][..],
        &["data", "certificate", "data", "process"][..],
        &["data", "certificate", "data", "provisioner"][..],
        &["data", "controller_admission"][..],
        &["data", "controller_admission", "data"][..],
        &["data", "controller_admission", "data", "process"][..],
        &["data", "controller_admission", "data", "runtime"][..],
        &[
            "data",
            "controller_admission",
            "data",
            "runtime",
            "container",
        ][..],
    ] {
        let mut selected = &value;
        for part in path {
            selected = selected
                .get(*part)
                .ok_or_else(|| anyhow::anyhow!("backup_offer_proof_map"))?;
        }
        ensure!(selected.is_object(), "backup_offer_proof_map");
    }
    let signed: SignedControllerOfferData =
        serde_json::from_value(value).map_err(|_| anyhow::anyhow!("backup_offer_proof_wire"))?;
    ensure!(signed.encode_data()? == bytes, "backup_offer_noncanonical");
    Ok(signed)
}

// This separate response carries the EXISTING full intent without base64 or
// JSON-string expansion. Only its small descriptor is signed by the future
// actual held Controller action; the generic enrollment frame stays 8192.
const CONTROLLER_RESPONSE_MAGIC: &[u8; 16] = b"DAY2HELDREPLY\0\0\x01";
const CONTROLLER_RESPONSE_PREFIX: usize = CONTROLLER_RESPONSE_MAGIC.len() + 3 * 4;
pub(in crate::security_epoch::native_enrollment) const MAX_CONTROLLER_RESPONSE_BYTES: usize =
    CONTROLLER_RESPONSE_PREFIX
        + crate::security_epoch::scheduled_backup::MAX_PAYLOAD
        + 2 * MAX_DATA_BYTES;
pub(in crate::security_epoch::native_enrollment) const CONTROLLER_RESPONSE_PURPOSE: &str =
    "scheduled-backup-held-controller-response-v1";
pub(in crate::security_epoch::native_enrollment) const ISSUER_CONTROLLER_CHALLENGE_PURPOSE: &str =
    "scheduled-backup-live-issuer-controller-challenge-v1";

// One private fixed-width family replaces the two JSON wire records in place.
// DATA conversion is not a native owner/creator/signing or receiving grant.
const INTRODUCTION_HEADER: [u8; 16] = *b"DAY2BKUPWIRE\x01\x01\0\0";
const SOURCE_DESCRIPTOR_HEADER: [u8; 16] = *b"DAY2BKUPWIRE\x01\x02\0\0";
const ISSUER_INTRODUCTION_BYTES: usize = 960;
const SOURCE_DESCRIPTOR_BYTES: usize = 400;
const COMPLETION_HEADER_BYTES: usize = day2_completion_page::FRAME_BYTES - 16;

fn digest_wire_data(value: &Digest) -> Result<[u8; 32]> {
    let text = value
        .as_str()
        .strip_prefix("sha256:")
        .filter(|x| x.len() == 64)
        .ok_or_else(|| anyhow::anyhow!("backup_fixed_digest_data"))?;
    let mut result = [0; 32];
    for (slot, pair) in result.iter_mut().zip(text.as_bytes().as_chunks::<2>().0) {
        ensure!(
            pair.iter()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b)),
            "backup_fixed_digest_data"
        );
        *slot = u8::from_str_radix(std::str::from_utf8(pair)?, 16)
            .map_err(|_| anyhow::anyhow!("backup_fixed_digest_data"))?;
    }
    Ok(result)
}

fn digest_from_wire_data(bytes: &[u8]) -> Result<Digest> {
    ensure!(bytes.len() == 32, "backup_fixed_digest_data");
    let mut text = String::from("sha256:");
    for byte in bytes {
        use std::fmt::Write as _;
        write!(&mut text, "{byte:02x}")?;
    }
    // These are the digest's bytes, NOT input to another SHA256 operation.
    Digest::try_from(text).map_err(|_| anyhow::anyhow!("backup_fixed_digest_data"))
}

fn signature_wire_data(value: &str) -> Result<[u8; 64]> {
    let mut signature = [0; 64];
    ensure!(
        value.len() == 86
            && URL_SAFE_NO_PAD.decode_slice(value, &mut signature).ok() == Some(64)
            && URL_SAFE_NO_PAD.encode(signature) == value,
        "backup_fixed_signature_data"
    );
    Ok(signature)
}

/// Exact received introduction bytes only; no re-encoding or owner witness.
pub(in crate::security_epoch::native_enrollment) fn issuer_introduction_commitment_data(
    bytes: &[u8],
) -> Result<Digest> {
    decode_issuer_controller_challenge_data(bytes)?;
    Digest::of(&("day2-backup-issuer-introduction-wire-v1", bytes))
}

/// Comparison shape for the future fixed native issuer signing entry. That
/// entry must derive these values from its SAME live attempt, original, held
/// cohort, frozen request and real socket-derived Controller. The saved
/// Controller action/original is not known to the issuer until the response;
/// this packet cannot claim that it has already derived either one.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::security_epoch::native_enrollment) struct IssuerControllerChallengeData {
    pub issuer: Digest,
    pub policy: Digest,
    pub controller_process: Digest,
    pub courier_request: Digest,
    pub intent: Digest,
    pub pending: Digest,
    pub receiver_challenge: Digest,
    pub issuer_challenge: Digest,
    pub comparison: SignedRecipientData,
    pub issuer_page: EnvelopeData,
}

/// The existing scheduled-Controller commitment, shared by the live challenge
/// participants. Each caller supplies its independently checked key and WHOLE
/// actual ProcessData; this digest is comparison DATA, never a native owner.
pub(in crate::security_epoch::native_enrollment) fn controller_process_commitment_data(
    public_key: &str,
    process: &super::ProcessData,
) -> Result<Digest> {
    Digest::of(&("day2-scheduled-backup-controller-v1", public_key, process))
}

/// Only the public bindings the Controller can derive independently from its
/// actual saved native action BEFORE receiving the issuer's first challenge.
/// This comparison value cannot construct or substitute for that action.
pub(in crate::security_epoch::native_enrollment) struct ControllerChallengeLocalData {
    pub controller_process: Digest,
    pub intent: Digest,
    pub pending: Digest,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::security_epoch::native_enrollment) struct SignedIssuerControllerChallengeData {
    pub data: IssuerControllerChallengeData,
    pub signature: String,
}

impl SignedIssuerControllerChallengeData {
    /// Fixed pre-key comparison only; an absent signature still cannot encode
    /// or verify as a complete introduction.
    pub(in crate::security_epoch::native_enrollment) fn validate_signing_data(&self) -> Result<()> {
        let d = &self.data;
        let c = &d.comparison.data;
        ensure!(
            d.issuer == c.issuer
                && d.policy == c.policy
                && d.pending == c.pending
                && d.courier_request == c.courier_request
                && d.receiver_challenge == c.receiver_challenge
                && d.receiver_challenge != d.issuer_challenge
                && c.issuer_page == d.issuer_page.issuer_reply_digest_data()?,
            "backup_issuer_introduction_changed"
        );
        for digest in [
            &d.issuer,
            &d.policy,
            &d.controller_process,
            &d.courier_request,
            &d.intent,
            &d.pending,
            &d.receiver_challenge,
            &d.issuer_challenge,
        ] {
            digest_wire_data(digest)?;
        }
        d.comparison.validate_signing_data()?;
        signature_wire_data(&d.comparison.signature)?;
        d.issuer_page.bytes_data()?;
        super::frame(ISSUER_CONTROLLER_CHALLENGE_PURPOSE, d)?;
        Ok(())
    }

    fn require_shape_data(&self) -> Result<()> {
        self.validate_signing_data()?;
        signature_wire_data(&self.signature)?;
        Ok(())
    }

    pub(in crate::security_epoch::native_enrollment) fn encode_data(&self) -> Result<Vec<u8>> {
        self.require_shape_data()?;
        let d = &self.data;
        let c = &d.comparison.data;
        let mut bytes = Vec::with_capacity(ISSUER_INTRODUCTION_BYTES);
        bytes.extend_from_slice(&INTRODUCTION_HEADER);
        for digest in [
            &d.issuer,
            &d.policy,
            &d.controller_process,
            &d.courier_request,
            &d.intent,
            &d.pending,
            &d.receiver_challenge,
            &d.issuer_challenge,
            &c.issuer,
            &c.policy,
            &c.pending,
            &c.courier_request,
            &c.receiver_challenge,
            &c.issuer_page,
        ] {
            bytes.extend_from_slice(&digest_wire_data(digest)?);
        }
        bytes.extend_from_slice(&signature_wire_data(&d.comparison.signature)?);
        bytes.extend_from_slice(&d.issuer_page.bytes_data()?);
        bytes.extend_from_slice(&signature_wire_data(&self.signature)?);
        ensure!(
            bytes.len() == ISSUER_INTRODUCTION_BYTES && bytes.len() <= MAX_DATA_BYTES,
            "backup_issuer_challenge_bound"
        );
        Ok(bytes)
    }

    /// Link introduced page DATA to the independently held actual Source
    /// envelope. This compares commitments/identity only, never creator or Known.
    pub(in crate::security_epoch::native_enrollment) fn require_source_page_data(
        &self,
        source: &EnvelopeData,
    ) -> Result<()> {
        self.require_shape_data()?;
        let actual = self.data.issuer_page.bytes_data()?;
        let source = source.bytes_data()?;
        ensure!(
            actual[..COMPLETION_HEADER_BYTES] == source[..COMPLETION_HEADER_BYTES]
                && actual[COMPLETION_HEADER_BYTES..] != source[COMPLETION_HEADER_BYTES..],
            "backup_issuer_introduction_source_page_changed"
        );
        Ok(())
    }

    /// Signature/DATA comparison only. Trust and local bindings come from the
    /// actual retained Controller. Courier wire commitment and both challenges
    /// are introduced by this authenticated issuer message, not independently
    /// preknown Controller values. The fixed native path must additionally
    /// check the borrowed actor/current cohort, freeze these introduced bytes
    /// in its SAME one-shot attempt, and echo them unchanged. The issuer then
    /// checks them against its OWN frozen request and actual fresh challenge.
    /// No role, saved action, source or original is constructed or renewed.
    pub(in crate::security_epoch::native_enrollment) fn verify_for_controller_data(
        &self,
        policy: &EnrollmentPolicy,
        held_certificate: &IssuerCertificate,
        expected_local: &ControllerChallengeLocalData,
    ) -> Result<()> {
        self.require_shape_data()?;
        held_certificate.verify(policy)?;
        ensure!(
            policy.scheduled_backup.is_some(),
            "backup_requester_disabled"
        );
        ensure!(
            self.data.controller_process == expected_local.controller_process
                && self.data.intent == expected_local.intent
                && self.data.pending == expected_local.pending
                && self.data.issuer == held_certificate.digest()?
                && self.data.policy == policy.digest()?
                && self.data.receiver_challenge != self.data.issuer_challenge,
            "backup_issuer_challenge_changed"
        );
        verify(
            &held_certificate.data.public_key,
            ISSUER_CONTROLLER_CHALLENGE_PURPOSE,
            &self.data,
            &self.signature,
        )?;
        verify(
            &held_certificate.data.public_key,
            COMPARISON_PURPOSE,
            &self.data.comparison.data,
            &self.data.comparison.signature,
        )
    }

    pub(in crate::security_epoch::native_enrollment) fn require_request_data(
        &self,
        frozen_request: &[u8],
    ) -> Result<()> {
        let request = decode_courier_request_data(frozen_request)?;
        ensure!(
            self.data.courier_request == courier_request_commitment_data(frozen_request)?
                && self.data.intent == request.intent
                && self.data.pending == request.pending
                && self.data.receiver_challenge == request.receiver_challenge
                && self.data.receiver_challenge != self.data.issuer_challenge,
            "backup_issuer_challenge_request_changed"
        );
        Ok(())
    }
}

pub(in crate::security_epoch::native_enrollment) fn decode_issuer_controller_challenge_data(
    bytes: &[u8],
) -> Result<SignedIssuerControllerChallengeData> {
    // Exact total/header before allocation, indexing, signature/frame parsing.
    ensure!(
        bytes.len() == ISSUER_INTRODUCTION_BYTES && bytes.starts_with(&INTRODUCTION_HEADER),
        "backup_issuer_challenge_bound"
    );
    let digest = |i: usize| digest_from_wire_data(&bytes[16 + i * 32..16 + (i + 1) * 32]);
    let comparison = SignedRecipientData {
        data: RecipientData {
            issuer: digest(8)?,
            policy: digest(9)?,
            pending: digest(10)?,
            courier_request: digest(11)?,
            receiver_challenge: digest(12)?,
            issuer_page: digest(13)?,
        },
        signature: URL_SAFE_NO_PAD.encode(&bytes[464..528]),
    };
    let result = SignedIssuerControllerChallengeData {
        data: IssuerControllerChallengeData {
            issuer: digest(0)?,
            policy: digest(1)?,
            controller_process: digest(2)?,
            courier_request: digest(3)?,
            intent: digest(4)?,
            pending: digest(5)?,
            receiver_challenge: digest(6)?,
            issuer_challenge: digest(7)?,
            comparison,
            issuer_page: EnvelopeData::from_bytes_data(
                bytes[528..896].try_into().expect("fixed envelope width"),
            ),
        },
        signature: URL_SAFE_NO_PAD.encode(&bytes[896..960]),
    };
    result.require_shape_data()?;
    Ok(result)
}

/// Point-in-time comparison DATA only. The native caller must derive ALL
/// expected fields and signing trust from its actual live action, original,
/// whole issuer cohort and frozen request. This cannot construct that owner.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::security_epoch::native_enrollment) struct ControllerSourceDescriptorData {
    pub issuer: Digest,
    pub policy: Digest,
    pub action: Digest,
    pub original: Digest,
    pub courier_request: Digest,
    pub receiver_challenge: Digest,
    pub issuer_challenge: Digest,
    pub intent_wire: Digest,
    pub pending_wire: Digest,
    pub issuer_introduction: Digest,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::security_epoch::native_enrollment) struct SignedControllerSourceData {
    pub data: ControllerSourceDescriptorData,
    pub signature: String,
}

fn encode_controller_descriptor_data(signed: &SignedControllerSourceData) -> Result<Vec<u8>> {
    super::frame(CONTROLLER_RESPONSE_PURPOSE, &signed.data)?;
    let d = &signed.data;
    let mut bytes = Vec::with_capacity(SOURCE_DESCRIPTOR_BYTES);
    bytes.extend_from_slice(&SOURCE_DESCRIPTOR_HEADER);
    for digest in [
        &d.issuer,
        &d.policy,
        &d.action,
        &d.original,
        &d.courier_request,
        &d.receiver_challenge,
        &d.issuer_challenge,
        &d.intent_wire,
        &d.pending_wire,
        &d.issuer_introduction,
    ] {
        bytes.extend_from_slice(&digest_wire_data(digest)?);
    }
    bytes.extend_from_slice(&signature_wire_data(&signed.signature)?);
    ensure!(
        bytes.len() == SOURCE_DESCRIPTOR_BYTES && bytes.len() <= MAX_DATA_BYTES,
        "backup_controller_response_bound"
    );
    Ok(bytes)
}

fn decode_controller_descriptor_data(bytes: &[u8]) -> Result<SignedControllerSourceData> {
    ensure!(
        bytes.len() == SOURCE_DESCRIPTOR_BYTES && bytes.starts_with(&SOURCE_DESCRIPTOR_HEADER),
        "backup_controller_response_bound"
    );
    let digest = |i: usize| digest_from_wire_data(&bytes[16 + i * 32..16 + (i + 1) * 32]);
    Ok(SignedControllerSourceData {
        data: ControllerSourceDescriptorData {
            issuer: digest(0)?,
            policy: digest(1)?,
            action: digest(2)?,
            original: digest(3)?,
            courier_request: digest(4)?,
            receiver_challenge: digest(5)?,
            issuer_challenge: digest(6)?,
            intent_wire: digest(7)?,
            pending_wire: digest(8)?,
            issuer_introduction: digest(9)?,
        },
        signature: URL_SAFE_NO_PAD.encode(&bytes[336..400]),
    })
}

/// Untrusted slices of one complete response. Successful framing and digest
/// comparison prove neither a valid signature nor a native actor/creator,
/// live source, final post, ACK, retirement, Known or permission to upload.
pub(in crate::security_epoch::native_enrollment) struct ControllerSourceResponseData<'wire> {
    pub intent: &'wire [u8],
    pub pending: &'wire [u8],
    pub signed: SignedControllerSourceData,
}

fn controller_response_size(intent: usize, pending: usize, signed: usize) -> Result<usize> {
    ensure!(
        intent > 0
            && intent <= crate::security_epoch::scheduled_backup::MAX_PAYLOAD
            && pending > 0
            && pending <= MAX_DATA_BYTES
            && signed > 0
            && signed <= MAX_DATA_BYTES,
        "backup_controller_response_bound"
    );
    let total = CONTROLLER_RESPONSE_PREFIX
        .checked_add(intent)
        .and_then(|n| n.checked_add(pending))
        .and_then(|n| n.checked_add(signed))
        .ok_or_else(|| anyhow::anyhow!("backup_controller_response_bound"))?;
    ensure!(
        total <= MAX_CONTROLLER_RESPONSE_BYTES,
        "backup_controller_response_bound"
    );
    Ok(total)
}

fn require_controller_response_data(
    intent: &[u8],
    pending: &[u8],
    signed: &SignedControllerSourceData,
) -> Result<()> {
    ensure!(
        signed.data.intent_wire == Digest::new(intent)
            && signed.data.pending_wire == Digest::new(pending)
            && signed.data.receiver_challenge != signed.data.issuer_challenge,
        "backup_controller_response_changed"
    );
    // Decode only the already bounded Pending portion with the existing
    // strict duplicate/unknown-field codec. Preserve its ORIGINAL wire bytes.
    let value: serde_json::Value = crate::json::decode(pending)
        .map_err(|_| anyhow::anyhow!("backup_controller_response_pending"))?;
    ensure!(
        value.is_object() && value.get("data").is_some_and(serde_json::Value::is_object),
        "backup_controller_response_pending_map"
    );
    let _: SignedPendingData = serde_json::from_value(value)
        .map_err(|_| anyhow::anyhow!("backup_controller_response_pending"))?;
    ensure!(
        signed.signature.len() == 86,
        "backup_controller_response_signature_data"
    );
    let mut signature = [0; 64];
    ensure!(
        URL_SAFE_NO_PAD
            .decode_slice(&signed.signature, &mut signature)
            .ok()
            == Some(64)
            && URL_SAFE_NO_PAD.encode(signature) == signed.signature,
        "backup_controller_response_signature_data"
    );
    Ok(())
}

pub(in crate::security_epoch::native_enrollment) fn encode_controller_response_data(
    intent: &[u8],
    pending: &[u8],
    signed: &SignedControllerSourceData,
) -> Result<Vec<u8>> {
    // Bounds precede descriptor serialization and full-response allocation.
    controller_response_size(intent.len(), pending.len(), 1)?;
    require_controller_response_data(intent, pending, signed)?;
    let descriptor = encode_controller_descriptor_data(signed)?;
    let total = controller_response_size(intent.len(), pending.len(), descriptor.len())?;
    let mut bytes = Vec::with_capacity(total);
    bytes.extend_from_slice(CONTROLLER_RESPONSE_MAGIC);
    for size in [intent.len(), pending.len(), descriptor.len()] {
        let size =
            u32::try_from(size).map_err(|_| anyhow::anyhow!("backup_controller_response_bound"))?;
        bytes.extend_from_slice(&size.to_le_bytes());
    }
    bytes.extend_from_slice(intent);
    bytes.extend_from_slice(pending);
    bytes.extend_from_slice(&descriptor);
    Ok(bytes)
}

pub(in crate::security_epoch::native_enrollment) fn decode_controller_response_data(
    bytes: &[u8],
) -> Result<ControllerSourceResponseData<'_>> {
    ensure!(
        bytes.len() >= CONTROLLER_RESPONSE_PREFIX
            && bytes.len() <= MAX_CONTROLLER_RESPONSE_BYTES
            && bytes.starts_with(CONTROLLER_RESPONSE_MAGIC),
        "backup_controller_response_bound"
    );
    let mut sizes = [0; 3];
    for (index, size) in sizes.iter_mut().enumerate() {
        let start = CONTROLLER_RESPONSE_MAGIC.len() + index * 4;
        let word: [u8; 4] = bytes[start..start + 4]
            .try_into()
            .map_err(|_| anyhow::anyhow!("backup_controller_response_bound"))?;
        *size = usize::try_from(u32::from_le_bytes(word))
            .map_err(|_| anyhow::anyhow!("backup_controller_response_bound"))?;
    }
    let [intent_len, pending_len, signed_len] = sizes;
    // Exact total BEFORE payload slicing, parsing, allocation or hashing.
    ensure!(
        controller_response_size(intent_len, pending_len, signed_len)? == bytes.len(),
        "backup_controller_response_bound"
    );
    let (intent, rest) = bytes[CONTROLLER_RESPONSE_PREFIX..].split_at(intent_len);
    let (pending, descriptor) = rest.split_at(pending_len);
    let signed = decode_controller_descriptor_data(descriptor)?;
    require_controller_response_data(intent, pending, &signed)?;
    Ok(ControllerSourceResponseData {
        intent,
        pending,
        signed,
    })
}

/// Scalar interval comparison only. A decoded interval is NOT a clock,
/// retained original, peer authenticity or permission. Native producers must
/// derive it from their actual same-attempt original before freezing the wire.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub(in crate::security_epoch::native_enrollment) struct CourierOriginalData {
    pub origin_ns: u64,
    pub sample_ns: u64,
    pub deadline_ns: u64,
}

// This is the existing five-second authentication allowance expressed only as
// a DATA shape bound. It starts no timer and never extends a native original.
const COURIER_ORIGINAL_MAX_SPAN_NS: u64 = 5_000_000_000;

impl CourierOriginalData {
    pub(in crate::security_epoch::native_enrollment) fn validate_data(&self) -> Result<()> {
        ensure!(
            self.origin_ns <= self.sample_ns
                && self.sample_ns < self.deadline_ns
                && self
                    .deadline_ns
                    .checked_sub(self.origin_ns)
                    .is_some_and(|span| span > 0 && span <= COURIER_ORIGINAL_MAX_SPAN_NS),
            "backup_courier_original_interval_data"
        );
        Ok(())
    }
}

impl<'de> Deserialize<'de> for CourierOriginalData {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        struct MapOnly;
        impl<'de> serde::de::Visitor<'de> for MapOnly {
            type Value = CourierOriginalData;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a courier original interval map")
            }
            fn visit_map<M: serde::de::MapAccess<'de>>(
                self,
                map: M,
            ) -> std::result::Result<Self::Value, M::Error> {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Wire {
                    origin_ns: u64,
                    sample_ns: u64,
                    deadline_ns: u64,
                }
                let wire = Wire::deserialize(serde::de::value::MapAccessDeserializer::new(map))?;
                let data = CourierOriginalData {
                    origin_ns: wire.origin_ns,
                    sample_ns: wire.sample_ns,
                    deadline_ns: wire.deadline_ns,
                };
                data.validate_data().map_err(|_| {
                    serde::de::Error::custom("backup_courier_original_interval_data")
                })?;
                Ok(data)
            }
        }
        deserializer.deserialize_map(MapOnly)
    }
}

/// Initial direct-courier comparison only. The real issuer must recover the
/// complete intent and Pending from the SAME live Controller action and join
/// their commitments before any image/page parsing. These digests and the
/// Job's challenge neither select trust nor prove CREATE or source custody.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "CourierRequestWire", into = "CourierRequestWire")]
pub(in crate::security_epoch::native_enrollment) struct CourierRequestData {
    pub intent: Digest,
    pub pending: Digest,
    pub receiver_challenge: Digest,
    pub original: CourierOriginalData,
}

// The closed enum consumes and validates the required tag in BOTH directions.
// A tagged struct serializer adds `kind`, but its strict struct deserializer
// does not consume that synthetic field under the pinned Serde derive.
#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
enum CourierRequestWire {
    #[serde(rename = "scheduled_backup_courier_v1")]
    Request {
        intent: Digest,
        pending: Digest,
        receiver_challenge: Digest,
        original: CourierOriginalData,
    },
}

impl From<CourierRequestData> for CourierRequestWire {
    fn from(value: CourierRequestData) -> Self {
        let CourierRequestData {
            intent,
            pending,
            receiver_challenge,
            original,
        } = value;
        Self::Request {
            intent,
            pending,
            receiver_challenge,
            original,
        }
    }
}

impl From<CourierRequestWire> for CourierRequestData {
    fn from(value: CourierRequestWire) -> Self {
        let CourierRequestWire::Request {
            intent,
            pending,
            receiver_challenge,
            original,
        } = value;
        Self {
            intent,
            pending,
            receiver_challenge,
            original,
        }
    }
}

impl CourierRequestData {
    pub(in crate::security_epoch::native_enrollment) fn encode_data(&self) -> Result<Vec<u8>> {
        self.original.validate_data()?;
        let bytes = serde_json::to_vec(self)?;
        ensure!(
            bytes.len() <= MAX_DATA_BYTES,
            "backup_courier_request_bound"
        );
        Ok(bytes)
    }
}

pub(in crate::security_epoch::native_enrollment) fn decode_courier_request_data(
    bytes: &[u8],
) -> Result<CourierRequestData> {
    ensure!(
        !bytes.is_empty() && bytes.len() <= MAX_DATA_BYTES,
        "backup_courier_request_bound"
    );
    let value: serde_json::Value =
        crate::json::decode(bytes).map_err(|_| anyhow::anyhow!("backup_courier_request_wire"))?;
    ensure!(
        value.is_object()
            && value.get("kind").and_then(serde_json::Value::as_str)
                == Some("scheduled_backup_courier_v1"),
        "backup_courier_request_map"
    );
    serde_json::from_value(value).map_err(|_| anyhow::anyhow!("backup_courier_request_wire"))
}

/// Bind the exact frozen wire bytes, not a later equivalent re-encoding. This
/// comparison digest is not a request admission or an authenticated creator.
pub(in crate::security_epoch::native_enrollment) fn courier_request_commitment_data(
    bytes: &[u8],
) -> Result<Digest> {
    ensure!(
        !bytes.is_empty() && bytes.len() <= MAX_DATA_BYTES,
        "backup_courier_request_bound"
    );
    Digest::of(&("day2-backup-direct-courier-request-wire-v1", bytes))
}

/// Mechanical receipt of BOTH issuer-pending packets, not source validation,
/// signature/creator admission, final posts, Known or upload permission.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "IssuerPendingReceiptWire", into = "IssuerPendingReceiptWire")]
pub(in crate::security_epoch::native_enrollment) struct IssuerPendingReceiptData {
    pub courier_request: Digest,
    pub comparison: Digest,
    pub reply_wire: Digest,
    pub issuer_page: Digest,
    pub receiver_challenge: Digest,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
enum IssuerPendingReceiptWire {
    #[serde(rename = "issuer_pending_receipt_v1")]
    Receipt {
        courier_request: Digest,
        comparison: Digest,
        reply_wire: Digest,
        issuer_page: Digest,
        receiver_challenge: Digest,
    },
}

impl From<IssuerPendingReceiptData> for IssuerPendingReceiptWire {
    fn from(value: IssuerPendingReceiptData) -> Self {
        let IssuerPendingReceiptData {
            courier_request,
            comparison,
            reply_wire,
            issuer_page,
            receiver_challenge,
        } = value;
        Self::Receipt {
            courier_request,
            comparison,
            reply_wire,
            issuer_page,
            receiver_challenge,
        }
    }
}

impl From<IssuerPendingReceiptWire> for IssuerPendingReceiptData {
    fn from(value: IssuerPendingReceiptWire) -> Self {
        let IssuerPendingReceiptWire::Receipt {
            courier_request,
            comparison,
            reply_wire,
            issuer_page,
            receiver_challenge,
        } = value;
        Self {
            courier_request,
            comparison,
            reply_wire,
            issuer_page,
            receiver_challenge,
        }
    }
}

impl IssuerPendingReceiptData {
    /// DATA construction only. The client retains this digest from its actual
    /// receive buffer; this function cannot prove that provenance or mint it.
    pub(in crate::security_epoch::native_enrollment) fn from_received_data(
        request: &[u8],
        reply: &IssuerReplyData,
        actual_wire_digest: &Digest,
    ) -> Result<Self> {
        Ok(Self {
            courier_request: courier_request_commitment_data(request)?,
            comparison: reply.comparison.digest_data()?,
            reply_wire: actual_wire_digest.clone(),
            issuer_page: reply.issuer_page.issuer_reply_digest_data()?,
            receiver_challenge: reply.comparison.data.receiver_challenge.clone(),
        })
    }

    pub(in crate::security_epoch::native_enrollment) fn encode_data(&self) -> Result<Vec<u8>> {
        let bytes = serde_json::to_vec(self)?;
        ensure!(bytes.len() <= MAX_DATA_BYTES, "backup_issuer_receipt_bound");
        Ok(bytes)
    }

    /// Issuer expectation must use its SAME frozen sent wire and page, never
    /// values or re-encoded bytes selected from the receipt being compared.
    pub(in crate::security_epoch::native_enrollment) fn require_exact_data(
        &self,
        request: &[u8],
        reply: &IssuerReplyData,
        reply_wire: &[u8],
    ) -> Result<()> {
        ensure!(
            self.courier_request == courier_request_commitment_data(request)?
                && self.courier_request == reply.comparison.data.courier_request
                && self.comparison == reply.comparison.digest_data()?
                && self.reply_wire == issuer_reply_wire_commitment_data(reply_wire)?
                && self.issuer_page == reply.issuer_page.issuer_reply_digest_data()?
                && self.issuer_page == reply.comparison.data.issuer_page
                && self.receiver_challenge == reply.comparison.data.receiver_challenge
                && decode_issuer_reply_data(reply_wire)? == *reply,
            "backup_issuer_receipt_changed"
        );
        Ok(())
    }
}

pub(in crate::security_epoch::native_enrollment) fn issuer_reply_wire_commitment_data(
    bytes: &[u8],
) -> Result<Digest> {
    ensure!(
        !bytes.is_empty() && bytes.len() <= MAX_ISSUER_REPLY_BYTES,
        "backup_issuer_reply_data_bound"
    );
    Digest::of(&("day2-backup-issuer-reply-wire-receipt-v1", bytes))
}

pub(in crate::security_epoch::native_enrollment) fn decode_issuer_pending_receipt_data(
    bytes: &[u8],
) -> Result<IssuerPendingReceiptData> {
    ensure!(
        !bytes.is_empty() && bytes.len() <= MAX_DATA_BYTES,
        "backup_issuer_receipt_bound"
    );
    let value: serde_json::Value =
        crate::json::decode(bytes).map_err(|_| anyhow::anyhow!("backup_issuer_receipt_wire"))?;
    ensure!(
        value.is_object()
            && value.get("kind").and_then(serde_json::Value::as_str)
                == Some("issuer_pending_receipt_v1"),
        "backup_issuer_receipt_map"
    );
    serde_json::from_value(value).map_err(|_| anyhow::anyhow!("backup_issuer_receipt_wire"))
}

/// Owned public bytes only. They must ultimately come from the actual retained
/// FreshPage; this DATA constructor is NOT proof that a caller created a page.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub(in crate::security_epoch) struct EnvelopeData(String);

impl EnvelopeData {
    pub(in crate::security_epoch::native_enrollment) fn from_bytes_data(
        bytes: [u8; day2_completion_page::FRAME_BYTES],
    ) -> Self {
        Self(URL_SAFE_NO_PAD.encode(bytes))
    }

    pub(in crate::security_epoch::native_enrollment) fn bytes_data(
        &self,
    ) -> Result<[u8; day2_completion_page::FRAME_BYTES]> {
        let mut bytes = [0; day2_completion_page::FRAME_BYTES];
        ensure!(
            URL_SAFE_NO_PAD.decode_slice(&self.0, &mut bytes).ok() == Some(bytes.len()),
            "backup_completion_envelope_data"
        );
        Ok(bytes)
    }

    pub(in crate::security_epoch::native_enrollment) fn issuer_reply_digest_data(
        &self,
    ) -> Result<Digest> {
        Digest::of(&("day2-backup-issuer-reply-page-data-v1", self))
    }
}

impl TryFrom<String> for EnvelopeData {
    type Error = anyhow::Error;

    fn try_from(value: String) -> Result<Self> {
        let mut bytes = [0; day2_completion_page::FRAME_BYTES];
        ensure!(
            value.len() == 491
                && URL_SAFE_NO_PAD.decode_slice(&value, &mut bytes).ok() == Some(bytes.len())
                && URL_SAFE_NO_PAD.encode(bytes) == value,
            "backup_completion_envelope_data"
        );
        Ok(Self(value))
    }
}

impl From<EnvelopeData> for String {
    fn from(value: EnvelopeData) -> Self {
        value.0
    }
}

/// The actual creator's pending-only statement. It does not predict Known or
/// attest any later post. The complete envelope already binds the intent,
/// image, destination, connection, nonces, operation and original commitment.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::security_epoch) struct PendingData {
    pub issuer: Digest,
    pub policy: Digest,
    pub controller_key: String,
    pub envelope: EnvelopeData,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::security_epoch) struct SignedPendingData {
    pub data: PendingData,
    pub signature: String,
}

impl SignedPendingData {
    /// Comparison only. Expected key/envelope must be derived by the actual
    /// retained creator/receiver path, never selected from this same packet.
    pub(in crate::security_epoch::native_enrollment) fn verify_data(
        &self,
        policy: &EnrollmentPolicy,
        held_certificate: &IssuerCertificate,
        expected_key: &str,
        expected_envelope: &EnvelopeData,
    ) -> Result<()> {
        held_certificate.verify(policy)?;
        ensure!(
            policy.scheduled_backup.is_some(),
            "backup_requester_disabled"
        );
        decode_key(expected_key)?;
        ensure!(
            self.data.issuer == held_certificate.digest()?
                && self.data.policy == policy.digest()?
                && self.data.controller_key == expected_key
                && &self.data.envelope == expected_envelope,
            "backup_pending_data_changed"
        );
        verify(expected_key, PENDING_PURPOSE, &self.data, &self.signature)
    }

    pub(in crate::security_epoch::native_enrollment) fn digest_data(&self) -> Result<Digest> {
        Digest::of(&("day2-backup-pending-completion-data-v1", self))
    }
}

/// Signed comparison for the frozen Pending-transfer set, not for the later
/// reply's actor. The request commitment is the actual fixed courier request;
/// the same retained receiver must also keep its real connector/message files.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::security_epoch::native_enrollment) struct RecipientData {
    pub issuer: Digest,
    pub policy: Digest,
    pub pending: Digest,
    pub courier_request: Digest,
    pub receiver_challenge: Digest,
    // Binds the distinct actual issuer-pending page, not the Controller's
    // source page and not a claim that either page is currently Known.
    pub issuer_page: Digest,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::security_epoch::native_enrollment) struct SignedRecipientData {
    pub data: RecipientData,
    pub signature: String,
}

impl SignedRecipientData {
    /// Same canonical purpose/frame bound as verification, before the fixed
    /// native signer uses its held key. This returns no authority or signature.
    pub(in crate::security_epoch::native_enrollment) fn validate_signing_data(&self) -> Result<()> {
        for digest in [
            &self.data.issuer,
            &self.data.policy,
            &self.data.pending,
            &self.data.courier_request,
            &self.data.receiver_challenge,
            &self.data.issuer_page,
        ] {
            digest_wire_data(digest)?;
        }
        super::frame(COMPARISON_PURPOSE, &self.data)?;
        Ok(())
    }

    /// The caller passes the SAME actual Controller-held certificate cohort,
    /// not a certificate selected by this reply or merely the configured root.
    /// No native owner, creator proof or upload disposition is returned.
    pub(in crate::security_epoch::native_enrollment) fn verify_data(
        &self,
        policy: &EnrollmentPolicy,
        held_certificate: &IssuerCertificate,
        pending: &SignedPendingData,
        expected: (&PendingData, &Digest, &Digest, &EnvelopeData),
    ) -> Result<()> {
        let (expected_pending, expected_request, expected_challenge, expected_issuer_page) =
            expected;
        pending.verify_data(
            policy,
            held_certificate,
            &expected_pending.controller_key,
            &expected_pending.envelope,
        )?;
        ensure!(
            pending.data == *expected_pending
                && self.data.issuer == held_certificate.digest()?
                && pending.data.issuer == self.data.issuer
                && self.data.policy == policy.digest()?
                && pending.data.policy == self.data.policy
                && self.data.pending == pending.digest_data()?
                && &self.data.courier_request == expected_request
                && &self.data.receiver_challenge == expected_challenge
                && expected_issuer_page != &expected_pending.envelope
                && self.data.issuer_page == expected_issuer_page.issuer_reply_digest_data()?,
            "backup_recipient_comparison_changed"
        );
        verify(
            &held_certificate.data.public_key,
            COMPARISON_PURPOSE,
            &self.data,
            &self.signature,
        )
    }

    pub(in crate::security_epoch::native_enrollment) fn digest_data(&self) -> Result<Digest> {
        Digest::of(&("day2-backup-issuer-settlement-data-v1", self))
    }
}

/// Fixed same-action ACK DATA. The real Controller must authenticate its
/// actual Job message before final posts/retirement/CAS. A matching value or
/// digest alone can neither perform those checks nor acknowledge future work.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::security_epoch::native_enrollment) struct ReceiverAckData {
    pub pending: Digest,
    pub comparison: Digest,
    pub courier_request: Digest,
    pub receiver_challenge: Digest,
}

impl ReceiverAckData {
    pub(in crate::security_epoch::native_enrollment) fn require_exact_data(
        &self,
        pending: &SignedPendingData,
        comparison: &SignedRecipientData,
    ) -> Result<()> {
        ensure!(
            self.pending == pending.digest_data()?
                && self.comparison == comparison.digest_data()?
                && self.pending == comparison.data.pending
                && self.courier_request == comparison.data.courier_request
                && self.receiver_challenge == comparison.data.receiver_challenge,
            "backup_receiver_ack_data_changed"
        );
        Ok(())
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(in crate::security_epoch::native_enrollment) enum PacketData {
    Ack { ack: ReceiverAckData },
}

impl PacketData {
    pub(in crate::security_epoch::native_enrollment) fn encode_data(&self) -> Result<Vec<u8>> {
        let bytes = serde_json::to_vec(self)?;
        ensure!(bytes.len() <= MAX_DATA_BYTES, "backup_handoff_data_bound");
        Ok(bytes)
    }
}

/// Bounded DATA decoding only; signature/expected-resource comparisons remain
/// mandatory and separate. Foreign decoder messages are never retained.
pub(in crate::security_epoch::native_enrollment) fn decode_data(
    bytes: &[u8],
) -> Result<PacketData> {
    ensure!(
        !bytes.is_empty() && bytes.len() <= MAX_DATA_BYTES,
        "backup_handoff_data_bound"
    );
    let value: serde_json::Value =
        crate::json::decode(bytes).map_err(|_| anyhow::anyhow!("backup_handoff_data_wire"))?;
    ensure!(value.is_object(), "backup_handoff_data_map");
    let records: &[&str] = match value.get("kind").and_then(serde_json::Value::as_str) {
        Some("ack") => &["/ack"],
        _ => anyhow::bail!("backup_handoff_data_kind"),
    };
    ensure!(
        records.iter().all(|path| value
            .pointer(path)
            .is_some_and(serde_json::Value::is_object)),
        "backup_handoff_data_map"
    );
    serde_json::from_value(value).map_err(|_| anyhow::anyhow!("backup_handoff_data_wire"))
}

/// Fixed issuer-pending reply DATA. The safe page component and the future
/// retained issuer producer/creator remain separate. Neither decoding this
/// value nor comparing signatures constructs a native recipient or settlement.
#[derive(Clone, PartialEq, Eq)]
pub(in crate::security_epoch::native_enrollment) struct IssuerReplyData {
    pub comparison: SignedRecipientData,
    pub issuer_page: EnvelopeData,
}

impl IssuerReplyData {
    pub(in crate::security_epoch::native_enrollment) fn encode_data(&self) -> Result<Vec<u8>> {
        ensure!(
            self.comparison.data.issuer_page == self.issuer_page.issuer_reply_digest_data()?,
            "backup_issuer_reply_envelope_changed"
        );
        let comparison = serde_json::to_vec(&self.comparison)?;
        ensure!(
            !comparison.is_empty() && comparison.len() <= MAX_DATA_BYTES,
            "backup_issuer_reply_data_bound"
        );
        let envelope = self.issuer_page.bytes_data()?;
        let mut bytes = Vec::with_capacity(ISSUER_REPLY_PREFIX + comparison.len());
        bytes.extend_from_slice(ISSUER_REPLY_MAGIC);
        bytes.extend_from_slice(&envelope);
        bytes.extend_from_slice(&u32::try_from(comparison.len())?.to_le_bytes());
        bytes.extend_from_slice(&comparison);
        Ok(bytes)
    }
}

/// One binary reply codec replaces the former Comparison JSON. It carries
/// bounded public DATA only; actual actor/creator/owner checks are still closed.
pub(in crate::security_epoch::native_enrollment) fn decode_issuer_reply_data(
    bytes: &[u8],
) -> Result<IssuerReplyData> {
    ensure!(
        bytes.len() > ISSUER_REPLY_PREFIX
            && bytes.len() <= MAX_ISSUER_REPLY_BYTES
            && bytes[..ISSUER_REPLY_MAGIC.len()] == *ISSUER_REPLY_MAGIC,
        "backup_issuer_reply_data_bound"
    );
    let frame_end = ISSUER_REPLY_MAGIC.len() + day2_completion_page::FRAME_BYTES;
    let frame: [u8; day2_completion_page::FRAME_BYTES] = bytes[ISSUER_REPLY_MAGIC.len()..frame_end]
        .try_into()
        .expect("bounded reply envelope");
    let length = u32::from_le_bytes(
        bytes[frame_end..ISSUER_REPLY_PREFIX]
            .try_into()
            .expect("bounded reply length"),
    ) as usize;
    ensure!(
        length != 0 && length <= MAX_DATA_BYTES && bytes.len() == ISSUER_REPLY_PREFIX + length,
        "backup_issuer_reply_data_bound"
    );
    let value: serde_json::Value = crate::json::decode(&bytes[ISSUER_REPLY_PREFIX..])
        .map_err(|_| anyhow::anyhow!("backup_issuer_reply_data_wire"))?;
    ensure!(
        value.is_object() && value.get("data").is_some_and(serde_json::Value::is_object),
        "backup_issuer_reply_data_map"
    );
    let comparison: SignedRecipientData = serde_json::from_value(value)
        .map_err(|_| anyhow::anyhow!("backup_issuer_reply_data_wire"))?;
    let issuer_page = EnvelopeData::from_bytes_data(frame);
    ensure!(
        comparison.data.issuer_page == issuer_page.issuer_reply_digest_data()?,
        "backup_issuer_reply_envelope_changed"
    );
    Ok(IssuerReplyData {
        comparison,
        issuer_page,
    })
}

/// Exact packet-one comparison DATA only. It owns no descriptors or observed
/// actor, and cannot admit a recipient or attest custody/lock continuity.
pub(in crate::security_epoch) struct CapturePacketData {
    pub pending: SignedPendingData,
    pub image: [u8; IMAGE_BYTES],
}

fn require_image_shape_data(image: &[u8; IMAGE_BYTES]) -> Result<()> {
    ensure!(
        image[..16] == *b"DAY2BACKUPIMAGE\0"
            && image[16..18] == [1, 1]
            && image[18..32]
                .iter()
                .chain(&image[88..])
                .all(|byte| *byte == 0)
            && u64::from_le_bytes(image[64..72].try_into().expect("fixed image length")) != 0,
        "backup_capture_image_frame_data"
    );
    Ok(())
}

/// Called only with the actual retained image's comparison frame. This codec
/// is not a descriptor writer or a Source/creator permission constructor.
pub(in crate::security_epoch) fn encode_capture_data(
    pending: &SignedPendingData,
    image: &[u8; IMAGE_BYTES],
) -> Result<Vec<u8>> {
    require_image_shape_data(image)?;
    let pending = serde_json::to_vec(pending)?;
    ensure!(
        !pending.is_empty() && pending.len() <= MAX_DATA_BYTES,
        "backup_capture_pending_data_bound"
    );
    let mut packet = Vec::with_capacity(CAPTURE_PREFIX_BYTES + pending.len());
    packet.extend_from_slice(CAPTURE_MAGIC);
    packet.extend_from_slice(image);
    packet.extend_from_slice(&u32::try_from(pending.len())?.to_le_bytes());
    packet.extend_from_slice(&pending);
    Ok(packet)
}

/// Exactly one binary framing and one strict map codec. No old standalone
/// Pending JSON or third image packet is accepted as packet one.
#[cfg(any(target_os = "linux", test))]
pub(in crate::security_epoch) fn capture_pending_wire_data(bytes: &[u8]) -> Result<&[u8]> {
    // Reuse the complete strict codec before returning the original slice.
    // Reserialization must not select the response's Pending commitment.
    decode_capture_data(bytes)?;
    Ok(&bytes[CAPTURE_PREFIX_BYTES..])
}

pub(in crate::security_epoch) fn decode_capture_data(bytes: &[u8]) -> Result<CapturePacketData> {
    ensure!(
        bytes.len() > CAPTURE_PREFIX_BYTES
            && bytes.len() <= MAX_CAPTURE_BYTES
            && bytes[..CAPTURE_MAGIC.len()] == *CAPTURE_MAGIC,
        "backup_capture_data_bound"
    );
    let image: [u8; IMAGE_BYTES] = bytes[16..112].try_into().expect("bounded image frame");
    require_image_shape_data(&image)?;
    let length =
        u32::from_le_bytes(bytes[112..116].try_into().expect("bounded pending length")) as usize;
    ensure!(
        length != 0 && length <= MAX_DATA_BYTES && bytes.len() == CAPTURE_PREFIX_BYTES + length,
        "backup_capture_pending_data_bound"
    );
    let value: serde_json::Value = crate::json::decode(&bytes[CAPTURE_PREFIX_BYTES..])
        .map_err(|_| anyhow::anyhow!("backup_capture_pending_data_wire"))?;
    ensure!(
        value.is_object() && value.get("data").is_some_and(serde_json::Value::is_object),
        "backup_capture_pending_data_map"
    );
    let pending = serde_json::from_value(value)
        .map_err(|_| anyhow::anyhow!("backup_capture_pending_data_wire"))?;
    Ok(CapturePacketData { pending, image })
}

/// Separate fixed-purpose DATA frame, never an enrollment/serving bound change.
pub(in crate::security_epoch::native_enrollment) const MAX_COURIER_READY_BYTES: usize =
    super::MAX_PACKET;
pub(in crate::security_epoch::native_enrollment) const COURIER_READY_PURPOSE: &str =
    "scheduled-backup-courier-ready-v1";
const COURIER_READY_KIND: &str = "scheduled_backup_courier_ready_v1";

/// Untrusted comparison DATA only. Contains no handle, clock or permission.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub(in crate::security_epoch::native_enrollment) struct CourierNamespaceData {
    pub device: u64,
    pub inode: u64,
}

impl<'de> Deserialize<'de> for CourierNamespaceData {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        struct MapOnly;
        impl<'de> serde::de::Visitor<'de> for MapOnly {
            type Value = CourierNamespaceData;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a fixed courier comparison map")
            }
            fn visit_map<M: serde::de::MapAccess<'de>>(
                self,
                map: M,
            ) -> std::result::Result<Self::Value, M::Error> {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Wire {
                    device: u64,
                    inode: u64,
                }
                let wire = Wire::deserialize(serde::de::value::MapAccessDeserializer::new(map))?;
                let data = CourierNamespaceData {
                    device: wire.device,
                    inode: wire.inode,
                };
                data.validate_data()
                    .map_err(|_| serde::de::Error::custom("backup_courier_ready_shape"))?;
                Ok(data)
            }
        }
        deserializer.deserialize_map(MapOnly)
    }
}

/// Untrusted comparison DATA only. Contains no handle, clock or permission.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub(in crate::security_epoch::native_enrollment) struct CourierNamespaceCatalogData {
    pub cgroup: CourierNamespaceData,
    pub mnt: CourierNamespaceData,
    pub pid: CourierNamespaceData,
    pub time: CourierNamespaceData,
    pub time_for_children: CourierNamespaceData,
    pub user: CourierNamespaceData,
}

impl<'de> Deserialize<'de> for CourierNamespaceCatalogData {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        struct MapOnly;
        impl<'de> serde::de::Visitor<'de> for MapOnly {
            type Value = CourierNamespaceCatalogData;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a fixed courier comparison map")
            }
            fn visit_map<M: serde::de::MapAccess<'de>>(
                self,
                map: M,
            ) -> std::result::Result<Self::Value, M::Error> {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Wire {
                    cgroup: CourierNamespaceData,
                    mnt: CourierNamespaceData,
                    pid: CourierNamespaceData,
                    time: CourierNamespaceData,
                    time_for_children: CourierNamespaceData,
                    user: CourierNamespaceData,
                }
                let wire = Wire::deserialize(serde::de::value::MapAccessDeserializer::new(map))?;
                let data = CourierNamespaceCatalogData {
                    cgroup: wire.cgroup,
                    mnt: wire.mnt,
                    pid: wire.pid,
                    time: wire.time,
                    time_for_children: wire.time_for_children,
                    user: wire.user,
                };
                data.validate_data()
                    .map_err(|_| serde::de::Error::custom("backup_courier_ready_shape"))?;
                Ok(data)
            }
        }
        deserializer.deserialize_map(MapOnly)
    }
}

/// Untrusted comparison DATA only. Contains no handle, clock or permission.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub(in crate::security_epoch::native_enrollment) struct CourierActorData {
    pub code: Digest,
    pub start_ticks: u64,
    pub boot: String,
    pub namespaces: CourierNamespaceCatalogData,
}

impl<'de> Deserialize<'de> for CourierActorData {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        struct MapOnly;
        impl<'de> serde::de::Visitor<'de> for MapOnly {
            type Value = CourierActorData;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a fixed courier comparison map")
            }
            fn visit_map<M: serde::de::MapAccess<'de>>(
                self,
                map: M,
            ) -> std::result::Result<Self::Value, M::Error> {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Wire {
                    code: Digest,
                    start_ticks: u64,
                    boot: String,
                    namespaces: CourierNamespaceCatalogData,
                }
                let wire = Wire::deserialize(serde::de::value::MapAccessDeserializer::new(map))?;
                let data = CourierActorData {
                    code: wire.code,
                    start_ticks: wire.start_ticks,
                    boot: wire.boot,
                    namespaces: wire.namespaces,
                };
                data.validate_data()
                    .map_err(|_| serde::de::Error::custom("backup_courier_ready_shape"))?;
                Ok(data)
            }
        }
        deserializer.deserialize_map(MapOnly)
    }
}

/// Untrusted comparison DATA only. Contains no handle, clock or permission.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub(in crate::security_epoch::native_enrollment) struct CourierReadyData {
    pub policy: Digest,
    pub issuer_generation: Digest,
    pub courier_request: Digest,
    pub intent: Digest,
    pub pending: Digest,
    pub receiver_challenge: Digest,
    pub issuer_challenge: Digest,
    pub issuer_self: super::PidfsComparisonData,
    pub issuer: CourierActorData,
    pub job_message: super::PidfsComparisonData,
    pub job_connection: super::PidfsComparisonData,
    pub job: CourierActorData,
    pub job_original: CourierOriginalData,
    pub issuer_original: CourierOriginalData,
}

impl<'de> Deserialize<'de> for CourierReadyData {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        struct MapOnly;
        impl<'de> serde::de::Visitor<'de> for MapOnly {
            type Value = CourierReadyData;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a fixed courier comparison map")
            }
            fn visit_map<M: serde::de::MapAccess<'de>>(
                self,
                map: M,
            ) -> std::result::Result<Self::Value, M::Error> {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Wire {
                    policy: Digest,
                    issuer_generation: Digest,
                    courier_request: Digest,
                    intent: Digest,
                    pending: Digest,
                    receiver_challenge: Digest,
                    issuer_challenge: Digest,
                    issuer_self: super::PidfsComparisonData,
                    issuer: CourierActorData,
                    job_message: super::PidfsComparisonData,
                    job_connection: super::PidfsComparisonData,
                    job: CourierActorData,
                    job_original: CourierOriginalData,
                    issuer_original: CourierOriginalData,
                }
                let wire = Wire::deserialize(serde::de::value::MapAccessDeserializer::new(map))?;
                let data = CourierReadyData {
                    policy: wire.policy,
                    issuer_generation: wire.issuer_generation,
                    courier_request: wire.courier_request,
                    intent: wire.intent,
                    pending: wire.pending,
                    receiver_challenge: wire.receiver_challenge,
                    issuer_challenge: wire.issuer_challenge,
                    issuer_self: wire.issuer_self,
                    issuer: wire.issuer,
                    job_message: wire.job_message,
                    job_connection: wire.job_connection,
                    job: wire.job,
                    job_original: wire.job_original,
                    issuer_original: wire.issuer_original,
                };
                data.validate_data()
                    .map_err(|_| serde::de::Error::custom("backup_courier_ready_shape"))?;
                Ok(data)
            }
        }
        deserializer.deserialize_map(MapOnly)
    }
}

impl CourierNamespaceData {
    fn validate_data(&self) -> Result<()> {
        ensure!(self.inode != 0, "backup_courier_namespace_data");
        Ok(())
    }
}

impl CourierNamespaceCatalogData {
    fn entries_data(&self) -> [(&'static str, &CourierNamespaceData); 6] {
        [
            ("cgroup", &self.cgroup),
            ("mnt", &self.mnt),
            ("pid", &self.pid),
            ("time", &self.time),
            ("time_for_children", &self.time_for_children),
            ("user", &self.user),
        ]
    }

    fn validate_data(&self) -> Result<()> {
        for (_, data) in self.entries_data() {
            data.validate_data()?;
        }
        Ok(())
    }
}

impl CourierActorData {
    fn validate_data(&self) -> Result<()> {
        ensure!(
            super::canonical_boot_data(&self.boot),
            "backup_courier_actor_boot_data"
        );
        self.namespaces.validate_data()
    }

    /// Subject projection only. Numeric PIDs are deliberately NOT compared
    /// across host/private views; live PIDFS/process joins remain native duties.
    pub(in crate::security_epoch::native_enrollment) fn matches_process_data(
        &self,
        process: &super::ProcessData,
    ) -> bool {
        self.code == process.code
            && self.start_ticks == process.start_ticks
            && self.boot == process.boot
            && self
                .namespaces
                .entries_data()
                .into_iter()
                .all(|(name, value)| {
                    process.namespaces.get(name) == Some(&(value.device, value.inode))
                })
    }
}

impl CourierReadyData {
    pub(in crate::security_epoch::native_enrollment) fn validate_data(&self) -> Result<()> {
        self.issuer_self.validate_data()?;
        self.job_message.validate_data()?;
        self.job_connection.validate_data()?;
        self.issuer.validate_data()?;
        self.job.validate_data()?;
        ensure!(
            self.receiver_challenge != self.issuer_challenge
                && self.job_message == self.job_connection
                && self.issuer_self.boot == self.issuer.boot
                && self.job_message.boot == self.job.boot
                && self.issuer.boot == self.job.boot
                && self.issuer.namespaces.time == self.job.namespaces.time
                && self.issuer.namespaces.time_for_children
                    == self.job.namespaces.time_for_children
                && self.issuer.namespaces.user == self.job.namespaces.user,
            "backup_courier_ready_comparison_data"
        );
        // Independent scalar shapes, NOT a cross-process clock meet. Claimed
        // namespace equality is not physical clock qualification or authority.
        self.job_original.validate_data()?;
        self.issuer_original.validate_data()?;
        Ok(())
    }
}

/// Signed DATA only, with ONE bounded raw decoder below. No Deserialize/From
/// parser can bypass its legacy-certificate nested-map and raw-uniqueness checks.
/// Cryptographic verification still supplies no native/authenticated owner.
#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename = "scheduled_backup_courier_ready_v1")]
pub(in crate::security_epoch::native_enrollment) struct SignedCourierReadyData {
    pub certificate: IssuerCertificate,
    pub data: CourierReadyData,
    pub signature: String,
}

fn courier_signature_shape_data(signature: &str) -> Result<()> {
    ensure!(signature.len() == 86, "backup_courier_ready_signature_data");
    let bytes = URL_SAFE_NO_PAD
        .decode(signature)
        .map_err(|_| anyhow::anyhow!("backup_courier_ready_signature_data"))?;
    ensure!(
        bytes.len() == 64 && URL_SAFE_NO_PAD.encode(&bytes) == signature,
        "backup_courier_ready_signature_data"
    );
    Ok(())
}

fn courier_certificate_process_shape_data(process: &super::ProcessData) -> Result<()> {
    const NAMES: [&str; 6] = ["cgroup", "mnt", "pid", "time", "time_for_children", "user"];
    ensure!(
        process.process != 0
            && super::canonical_boot_data(&process.boot)
            && process.namespaces.keys().map(String::as_str).eq(NAMES)
            && process.namespaces.values().all(|pair| pair.1 != 0),
        "backup_courier_ready_certificate_process_data"
    );
    Ok(())
}

fn courier_ready_signature_frame_data(data: &CourierReadyData) -> Result<Vec<u8>> {
    // The existing fixed-domain frame applies its OWN 8192-byte ceiling, in
    // addition to the separate whole outer wire check at encode/decode.
    super::frame(COURIER_READY_PURPOSE, data)
}

impl SignedCourierReadyData {
    /// Pure shape and canonical-frame bound before the fixed native signer.
    /// An absent signature remains invalid for every encoder/receiver.
    pub(in crate::security_epoch::native_enrollment) fn validate_signing_data(&self) -> Result<()> {
        self.data.validate_data()?;
        courier_signature_shape_data(&self.certificate.signature)?;
        courier_certificate_process_shape_data(&self.certificate.data.process)?;
        courier_certificate_process_shape_data(&self.certificate.data.provisioner)?;
        // Reuse syntax only. This temporary public selection is NOT the trust
        // root: verify_data uses the independently supplied actual policy.
        super::super::root_kms::KmsRootSelection {
            version: self.certificate.data.root_version.clone(),
            public_key: self.certificate.data.public_key.clone(),
        }
        .validate()
        .map_err(|_| anyhow::anyhow!("backup_courier_ready_certificate_data"))?;
        ensure!(
            self.data.policy == self.certificate.data.policy
                && self.data.issuer_generation == self.certificate.digest()?
                && self
                    .data
                    .issuer
                    .matches_process_data(&self.certificate.data.process),
            "backup_courier_ready_certificate_changed"
        );
        courier_ready_signature_frame_data(&self.data)?;
        Ok(())
    }

    fn validate_data(&self) -> Result<()> {
        self.validate_signing_data()?;
        courier_signature_shape_data(&self.signature)
    }

    pub(in crate::security_epoch::native_enrollment) fn encode_data(&self) -> Result<Vec<u8>> {
        self.validate_data()?;
        let bytes = serde_json::to_vec(self)?;
        ensure!(
            bytes.len() <= MAX_COURIER_READY_BYTES,
            "backup_courier_ready_bound"
        );
        Ok(bytes)
    }

    /// Signature/transcript comparison ONLY. Actual caller must separately
    /// retain/qualify native actors, physical clocks and BOTH original lineages.
    pub(in crate::security_epoch::native_enrollment) fn verify_data(
        &self,
        policy: &EnrollmentPolicy,
        expected_issuer_generation: &Digest,
        frozen_request: &[u8],
    ) -> Result<()> {
        // Programmatically constructed DATA gets the same complete shape and
        // two cap checks as the encoder/decoder; no trusted-constructor shortcut.
        self.encode_data()?;
        let request = decode_courier_request_data(frozen_request)?;
        let selected = policy
            .scheduled_backup
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("backup_courier_ready_disabled"))?;
        ensure!(
            &self.data.issuer_generation == expected_issuer_generation
                && self.data.job.code == selected.executable
                && self.data.courier_request == courier_request_commitment_data(frozen_request)?
                && self.data.intent == request.intent
                && self.data.pending == request.pending
                && self.data.receiver_challenge == request.receiver_challenge
                && self.data.job_original == request.original
                && self.data.policy == policy.digest()?,
            "backup_courier_ready_request_changed"
        );
        self.certificate
            .verify(policy)
            .map_err(|_| anyhow::anyhow!("backup_courier_ready_root_refused"))?;
        verify(
            &self.certificate.data.public_key,
            COURIER_READY_PURPOSE,
            &self.data,
            &self.signature,
        )
        .map_err(|_| anyhow::anyhow!("backup_courier_ready_signature_refused"))
    }
}

fn courier_ready_map_nodes(value: &serde_json::Value) -> Result<()> {
    for path in [
        "",
        "/certificate",
        "/certificate/data",
        "/certificate/data/process",
        "/certificate/data/provisioner",
        "/certificate/data/process/namespaces",
        "/certificate/data/provisioner/namespaces",
        "/data",
        "/data/issuer_self",
        "/data/job_message",
        "/data/job_connection",
        "/data/issuer",
        "/data/job",
        "/data/issuer/namespaces",
        "/data/job/namespaces",
        "/data/job_original",
        "/data/issuer_original",
    ] {
        ensure!(
            value
                .pointer(path)
                .is_some_and(serde_json::Value::is_object),
            "backup_courier_ready_map"
        );
    }
    for actor in ["issuer", "job"] {
        for name in ["cgroup", "mnt", "pid", "time", "time_for_children", "user"] {
            ensure!(
                value
                    .pointer(&format!("/data/{actor}/namespaces/{name}"))
                    .is_some_and(serde_json::Value::is_object),
                "backup_courier_ready_map"
            );
        }
    }
    Ok(())
}

pub(in crate::security_epoch::native_enrollment) fn decode_courier_ready_data(
    bytes: &[u8],
) -> Result<SignedCourierReadyData> {
    ensure!(
        !bytes.is_empty() && bytes.len() <= MAX_COURIER_READY_BYTES,
        "backup_courier_ready_bound"
    );
    let value: serde_json::Value =
        crate::json::decode(bytes).map_err(|_| anyhow::anyhow!("backup_courier_ready_wire"))?;
    courier_ready_map_nodes(&value)?;
    ensure!(
        value.get("kind").and_then(serde_json::Value::as_str) == Some(COURIER_READY_KIND),
        "backup_courier_ready_kind"
    );
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Wire {
        kind: String,
        certificate: IssuerCertificate,
        data: CourierReadyData,
        signature: String,
    }
    let wire: Wire =
        serde_json::from_value(value).map_err(|_| anyhow::anyhow!("backup_courier_ready_wire"))?;
    ensure!(wire.kind == COURIER_READY_KIND, "backup_courier_ready_kind");
    let signed = SignedCourierReadyData {
        certificate: wire.certificate,
        data: wire.data,
        signature: wire.signature,
    };
    signed.encode_data()?;
    Ok(signed)
}

#[cfg(test)]
pub(in crate::security_epoch) mod tests;
