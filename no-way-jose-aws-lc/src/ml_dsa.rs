//! Pure ML-DSA signatures with an empty context for JWS ([RFC 9964](https://www.rfc-editor.org/rfc/rfc9964)).
//! Use [`MlDsa44`], [`MlDsa65`] or [`MlDsa87`] with the usual signing and verification APIs.
//! AWS-LC generates keys and uses randomized signing.
//! A private AKP contains a 32-byte seed and its corresponding public key.
//!
//! ```
//! use no_way_jose_core::{json::RawJson, validation::NoValidation, CompactJws, UnsignedToken};
//! use no_way_jose_aws_lc::ml_dsa::MlDsa65;
//!
//! let sk = MlDsa65::generate()?;
//! let vk = MlDsa65::verifying_key(&sk)?;
//! let signed = UnsignedToken::<MlDsa65, _>::new(RawJson(r#"{"sub":"alice"}"#.into())).sign(&sk)?;
//! let received: CompactJws<MlDsa65> = signed.to_string().parse()?;
//! let verified = received.verify(&vk, &NoValidation::dangerous_no_validation())?;
//! assert_eq!(verified.claims.0, r#"{"sub":"alice"}"#);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use aws_lc_rs::signature::{
    self, KeyPair, ParsedPublicKey, PqdsaKeyPair, PqdsaSigningAlgorithm, PqdsaVerificationAlgorithm,
};
use core::marker::PhantomData;
use error_stack::Report;
use no_way_jose_core::algorithm::{JwsAlgorithm, Signer, Verifier};
use no_way_jose_core::error::{JoseError, JoseResult};
use no_way_jose_core::jwk::{AkpParams, Jwk, JwkKeyConvert, JwkParams, KeyOp, KeyUse};
use no_way_jose_core::key::{HasKey, Signing, Verifying};
use zeroize::Zeroizing;

// Keep the wire identifier, native algorithms and RFC 9881 OID bound together.
#[doc(hidden)]
pub trait Parameters: Sized + Send + Sync + 'static {
    const ALG: &'static str;
    const SIGN: &'static PqdsaSigningAlgorithm;
    const VERIFY: &'static PqdsaVerificationAlgorithm;
    const OID: pkcs8::ObjectIdentifier;
}

/// A native signing key and its RFC 9964 seed.
pub struct PrivateKey<P> {
    pair: PqdsaKeyPair,
    seed: Zeroizing<[u8; 32]>,
    marker: PhantomData<P>,
}

/// A parsed native verifying key bound to its ML-DSA parameter set.
#[derive(Clone)]
pub struct PublicKey<P>(ParsedPublicKey, PhantomData<P>);

/// An RFC 9964 signature algorithm backed by AWS-LC.
#[derive(Clone, Copy)]
pub struct MlDsa<const N: u8>;

/// ML-DSA-44 with an empty context.
pub type MlDsa44 = MlDsa<44>;

impl Parameters for MlDsa44 {
    const ALG: &'static str = "ML-DSA-44";
    const SIGN: &'static PqdsaSigningAlgorithm = &signature::ML_DSA_44_SIGNING;
    const VERIFY: &'static PqdsaVerificationAlgorithm = &signature::ML_DSA_44;
    const OID: pkcs8::ObjectIdentifier =
        pkcs8::ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.17");
}

/// ML-DSA-65 with an empty context.
pub type MlDsa65 = MlDsa<65>;

impl Parameters for MlDsa65 {
    const ALG: &'static str = "ML-DSA-65";
    const SIGN: &'static PqdsaSigningAlgorithm = &signature::ML_DSA_65_SIGNING;
    const VERIFY: &'static PqdsaVerificationAlgorithm = &signature::ML_DSA_65;
    const OID: pkcs8::ObjectIdentifier =
        pkcs8::ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.18");
}

/// ML-DSA-87 with an empty context.
pub type MlDsa87 = MlDsa<87>;

impl Parameters for MlDsa87 {
    const ALG: &'static str = "ML-DSA-87";
    const SIGN: &'static PqdsaSigningAlgorithm = &signature::ML_DSA_87_SIGNING;
    const VERIFY: &'static PqdsaVerificationAlgorithm = &signature::ML_DSA_87;
    const OID: pkcs8::ObjectIdentifier =
        pkcs8::ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.19");
}

impl<const N: u8> MlDsa<N>
where
    Self: Parameters,
{
    /// Generate the key pair inside AWS-LC.
    ///
    /// # Errors
    /// Returns an error if key generation or seed export fails.
    pub fn generate() -> JoseResult<no_way_jose_core::SigningKey<Self>> {
        generate::<Self>().map(no_way_jose_core::key::Key::new)
    }

    /// Parse the signing key's public component for repeated verification.
    ///
    /// # Errors
    /// Returns an error if AWS-LC cannot parse the public key.
    pub fn verifying_key(
        key: &no_way_jose_core::SigningKey<Self>,
    ) -> JoseResult<no_way_jose_core::VerifyingKey<Self>> {
        public_key::<Self>(key.inner().pair.public_key().as_ref())
            .map(no_way_jose_core::key::Key::new)
    }
}

impl<const N: u8> JwsAlgorithm for MlDsa<N>
where
    Self: Parameters,
{
    const ALG: &'static str = <Self as Parameters>::ALG;
}

impl<const N: u8> HasKey<Signing> for MlDsa<N>
where
    Self: Parameters,
{
    type Key = PrivateKey<Self>;
}

impl<const N: u8> HasKey<Verifying> for MlDsa<N>
where
    Self: Parameters,
{
    type Key = PublicKey<Self>;
}

impl<const N: u8> Signer for MlDsa<N>
where
    Self: Parameters,
{
    fn sign(key: &PrivateKey<Self>, input: &[u8]) -> JoseResult<Vec<u8>> {
        let mut signature = vec![0; Self::SIGN.signature_len()];
        let len = key
            .pair
            .sign(input, &mut signature)
            .map_err(|_| Report::new(JoseError::CryptoError))?;
        signature.truncate(len);
        Ok(signature)
    }
}

impl<const N: u8> Verifier for MlDsa<N>
where
    Self: Parameters,
{
    fn verify(key: &PublicKey<Self>, input: &[u8], signature: &[u8]) -> JoseResult<()> {
        key.0
            .verify_sig(input, signature)
            .map_err(|_| Report::new(JoseError::CryptoError))
    }
}

impl<const N: u8> JwkKeyConvert<Signing> for MlDsa<N>
where
    Self: Parameters,
{
    fn key_to_jwk(key: &PrivateKey<Self>) -> Jwk {
        akp::<Self>(
            key.pair.public_key().as_ref().to_vec(),
            Some(key.seed.to_vec()),
        )
    }

    fn key_from_jwk(key: &Jwk) -> JoseResult<PrivateKey<Self>> {
        import_private(params::<Self>(key, KeyOp::Sign)?)
    }
}

impl<const N: u8> JwkKeyConvert<Verifying> for MlDsa<N>
where
    Self: Parameters,
{
    fn key_to_jwk(key: &PublicKey<Self>) -> Jwk {
        akp::<Self>(key.0.as_ref().to_vec(), None)
    }

    fn key_from_jwk(key: &Jwk) -> JoseResult<PublicKey<Self>> {
        let params = params::<Self>(key, KeyOp::Verify)?;
        import_public::<Self>(params)
    }
}

fn params<P: Parameters>(key: &Jwk, operation: KeyOp) -> JoseResult<&AkpParams> {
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

fn akp<P: Parameters>(public: Vec<u8>, private: Option<Vec<u8>>) -> Jwk {
    Jwk {
        alg: Some(P::ALG.into()),
        kid: None,
        use_: None,
        key_ops: None,
        key: JwkParams::Akp(AkpParams { public, private }),
    }
}

fn generate<P: Parameters>() -> JoseResult<PrivateKey<P>> {
    let pair = PqdsaKeyPair::generate(P::SIGN).map_err(|_| Report::new(JoseError::CryptoError))?;
    // AWS-LC's raw private key is expanded. The RFC 9881 seed form is available through PKCS#8.
    let document = pair
        .to_pkcs8v1()
        .map_err(|_| Report::new(JoseError::CryptoError))?;
    let seed = seed_from_pkcs8(document.as_ref(), P::OID)
        .map_err(|_| Report::new(JoseError::CryptoError))?;
    Ok(PrivateKey {
        pair,
        seed,
        marker: PhantomData,
    })
}

fn import_private<P: Parameters>(params: &AkpParams) -> JoseResult<PrivateKey<P>> {
    let seed: &[u8; 32] = params
        .private
        .as_deref()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| Report::new(JoseError::InvalidKey))?;
    let pair =
        PqdsaKeyPair::from_seed(P::SIGN, seed).map_err(|_| Report::new(JoseError::InvalidKey))?;
    if pair.public_key().as_ref() != params.public {
        return Err(Report::new(JoseError::InvalidKey));
    }
    Ok(PrivateKey {
        pair,
        seed: Zeroizing::new(*seed),
        marker: PhantomData,
    })
}

fn public_key<P: Parameters>(bytes: &[u8]) -> JoseResult<PublicKey<P>> {
    // AWS-LC also accepts SubjectPublicKeyInfo. AKP requires the raw public key.
    if bytes.len() != P::SIGN.public_key_len() {
        return Err(Report::new(JoseError::InvalidKey));
    }
    ParsedPublicKey::new(P::VERIFY, bytes)
        .map(|key| PublicKey(key, PhantomData))
        .map_err(|_| Report::new(JoseError::InvalidKey))
}

fn import_public<P: Parameters>(params: &AkpParams) -> JoseResult<PublicKey<P>> {
    if params.private.is_some() {
        import_private::<P>(params)?;
    }
    public_key::<P>(&params.public)
}

fn seed_from_pkcs8(
    encoded: &[u8],
    oid: pkcs8::ObjectIdentifier,
) -> Result<Zeroizing<[u8; 32]>, pkcs8::Error> {
    use pkcs8::der::asn1::{ContextSpecific, OctetStringRef};
    use pkcs8::der::{Decode, Reader, SliceReader, TagNumber};

    let info = pkcs8::PrivateKeyInfoRef::from_der(encoded)?;
    info.algorithm.assert_algorithm_oid(oid)?;
    if info.algorithm.parameters.is_some() {
        return Err(pkcs8::KeyError::Invalid.into());
    }
    let mut reader = SliceReader::new(info.private_key.as_bytes())?;
    let seed = ContextSpecific::<&OctetStringRef>::decode_implicit(&mut reader, TagNumber(0))?
        .ok_or(pkcs8::KeyError::Invalid)?;
    let seed = seed
        .value
        .as_bytes()
        .try_into()
        .map_err(|_| pkcs8::KeyError::Invalid)?;
    reader.finish()?;
    Ok(Zeroizing::new(seed))
}
