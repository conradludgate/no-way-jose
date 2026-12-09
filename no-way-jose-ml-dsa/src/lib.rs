//! Pure ML-DSA signatures with an empty context for JWS ([RFC 9964](https://www.rfc-editor.org/rfc/rfc9964)).
//! Use [`MlDsa44`], [`MlDsa65`] or [`MlDsa87`] with the usual signing and verification APIs.
//! Signing uses the deterministic variant of pure ML-DSA.
//! A private AKP contains a 32-byte seed and its corresponding public key.
//!
//! ```
//! use no_way_jose_core::{json::RawJson, validation::NoValidation, CompactJws, UnsignedToken};
//! use no_way_jose_ml_dsa::MlDsa65;
//!
//! let sk = MlDsa65::generate()?;
//! let vk = MlDsa65::verifying_key(&sk);
//! let signed = UnsignedToken::<MlDsa65, _>::new(RawJson(r#"{"sub":"alice"}"#.into())).sign(&sk)?;
//! let received: CompactJws<MlDsa65> = signed.to_string().parse()?;
//! let verified = received.verify(&vk, &NoValidation::dangerous_no_validation())?;
//! assert_eq!(verified.claims.0, r#"{"sub":"alice"}"#);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![no_std]

extern crate alloc;

use alloc::vec::Vec;
use core::marker::PhantomData;
use error_stack::Report;
use ml_dsa::{EncodedVerifyingKey, MlDsaParams, Signature};
use no_way_jose_core::algorithm::{JwsAlgorithm, Signer, Verifier};
use no_way_jose_core::error::{JoseError, JoseResult};
use no_way_jose_core::jwk::{AkpParams, Jwk, JwkKeyConvert, JwkParams, KeyOp, KeyUse};
use no_way_jose_core::key::{HasKey, Signing, Verifying};

/// A registered RFC 9964 parameter set.
pub trait ParameterSet: MlDsaParams + Send + Sync + 'static {
    const ALG: &'static str;
}

impl ParameterSet for ml_dsa::MlDsa44 {
    const ALG: &'static str = "ML-DSA-44";
}

/// ML-DSA-44 JWS algorithm.
pub type MlDsa44 = MlDsa<ml_dsa::MlDsa44>;

impl ParameterSet for ml_dsa::MlDsa65 {
    const ALG: &'static str = "ML-DSA-65";
}

/// ML-DSA-65 JWS algorithm.
pub type MlDsa65 = MlDsa<ml_dsa::MlDsa65>;

impl ParameterSet for ml_dsa::MlDsa87 {
    const ALG: &'static str = "ML-DSA-87";
}

/// ML-DSA-87 JWS algorithm.
pub type MlDsa87 = MlDsa<ml_dsa::MlDsa87>;

/// ML-DSA signature algorithm bound to a single parameter set.
pub struct MlDsa<P>(PhantomData<P>);

impl<P: ParameterSet> MlDsa<P> {
    /// Generate a signing key using the operating system RNG.
    pub fn generate() -> JoseResult<no_way_jose_core::SigningKey<Self>> {
        use ml_dsa::Generate;
        ml_dsa::SigningKey::try_generate()
            .map(no_way_jose_core::key::Key::new)
            .map_err(|_| Report::new(JoseError::CryptoError))
    }

    /// Derive the public verifying key.
    pub fn verifying_key(
        key: &no_way_jose_core::SigningKey<Self>,
    ) -> no_way_jose_core::VerifyingKey<Self> {
        no_way_jose_core::key::Key::new(ml_dsa::Keypair::verifying_key(key.inner()))
    }
}

impl<P: ParameterSet> JwsAlgorithm for MlDsa<P> {
    const ALG: &'static str = P::ALG;
}

impl<P: ParameterSet> HasKey<Signing> for MlDsa<P> {
    type Key = ml_dsa::SigningKey<P>;
}

impl<P: ParameterSet> HasKey<Verifying> for MlDsa<P> {
    type Key = ml_dsa::VerifyingKey<P>;
}

impl<P: ParameterSet> Signer for MlDsa<P> {
    fn sign(key: &ml_dsa::SigningKey<P>, input: &[u8]) -> JoseResult<Vec<u8>> {
        let signature: Signature<P> = ml_dsa::Signer::try_sign(key, input)
            .map_err(|_| Report::new(JoseError::CryptoError))?;
        Ok(signature.encode().to_vec())
    }
}

impl<P: ParameterSet> Verifier for MlDsa<P> {
    fn verify(key: &ml_dsa::VerifyingKey<P>, input: &[u8], signature: &[u8]) -> JoseResult<()> {
        let signature =
            Signature::<P>::try_from(signature).map_err(|_| Report::new(JoseError::CryptoError))?;
        ml_dsa::Verifier::verify(key, input, &signature)
            .map_err(|_| Report::new(JoseError::CryptoError))
    }
}

fn params<P: ParameterSet>(key: &Jwk, operation: KeyOp) -> JoseResult<&AkpParams> {
    if key.use_ == Some(KeyUse::Enc)
        || key
            .key_ops
            .as_ref()
            .is_some_and(|ops| !ops.contains(&operation))
    {
        return Err(Report::new(JoseError::InvalidKey));
    }
    match &key.key {
        JwkParams::Akp(params) if key.alg.as_deref() == Some(P::ALG) => Ok(params),
        _ => Err(Report::new(JoseError::InvalidKey)),
    }
}

fn import_private<P: ParameterSet>(params: &AkpParams) -> JoseResult<ml_dsa::SigningKey<P>> {
    let seed = params
        .private
        .as_deref()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| Report::new(JoseError::InvalidKey))?;
    let key = ml_dsa::SigningKey::<P>::from_seed(seed);
    if key.as_ref().encode().as_slice() != params.public {
        return Err(Report::new(JoseError::InvalidKey));
    }
    Ok(key)
}

fn akp<P: ParameterSet>(public: Vec<u8>, private: Option<Vec<u8>>) -> Jwk {
    Jwk {
        alg: Some(P::ALG.into()),
        kid: None,
        use_: None,
        key_ops: None,
        key: JwkParams::Akp(AkpParams { public, private }),
    }
}

impl<P: ParameterSet> JwkKeyConvert<Signing> for MlDsa<P> {
    fn key_to_jwk(key: &ml_dsa::SigningKey<P>) -> Jwk {
        akp::<P>(key.as_ref().encode().to_vec(), Some(key.as_seed().to_vec()))
    }

    fn key_from_jwk(key: &Jwk) -> JoseResult<ml_dsa::SigningKey<P>> {
        import_private(params::<P>(key, KeyOp::Sign)?)
    }
}

impl<P: ParameterSet> JwkKeyConvert<Verifying> for MlDsa<P> {
    fn key_to_jwk(key: &ml_dsa::VerifyingKey<P>) -> Jwk {
        akp::<P>(key.encode().to_vec(), None)
    }

    fn key_from_jwk(key: &Jwk) -> JoseResult<ml_dsa::VerifyingKey<P>> {
        let params = params::<P>(key, KeyOp::Verify)?;
        if params.private.is_some() {
            let signing_key = import_private::<P>(params)?;
            return Ok(ml_dsa::Keypair::verifying_key(&signing_key));
        }
        let bytes = EncodedVerifyingKey::<P>::try_from(params.public.as_slice())
            .map_err(|_| Report::new(JoseError::InvalidKey))?;
        Ok(ml_dsa::VerifyingKey::decode(&bytes))
    }
}
