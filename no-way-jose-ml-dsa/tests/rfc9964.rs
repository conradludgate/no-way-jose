use no_way_jose_aws_lc::ml_dsa as aws_lc;
use no_way_jose_core::jwk::{FromJwk, Jwk, JwkParams, ToJwk};
use no_way_jose_core::validation::NoValidation;
use no_way_jose_core::{CompactJws, SigningKey, UnsignedToken, VerifyingKey, base64url};
use no_way_jose_ml_dsa::{MlDsa44, MlDsa65, MlDsa87};
use sha2::{Digest, Sha256};

fn check<A, B>(key_bytes: &[u8], jws: &str)
where
    A: no_way_jose_core::algorithm::Signer + no_way_jose_core::algorithm::Verifier,
    B: no_way_jose_core::algorithm::Verifier,
    VerifyingKey<B>: FromJwk,
    SigningKey<A>: FromJwk + ToJwk,
    VerifyingKey<A>: FromJwk + ToJwk,
{
    let key = Jwk::from_json(key_bytes).unwrap();
    let sk = SigningKey::<A>::from_jwk(&key).unwrap();
    let vk = VerifyingKey::<A>::from_jwk(&key).unwrap();
    let mut exported = sk.to_jwk();
    exported.kid = key.kid.clone();
    assert_eq!(exported.to_json(), key.to_json());
    let public = vk.to_jwk();
    assert!(matches!(&public.key, JwkParams::Akp(p) if p.private.is_none()));
    assert_eq!(
        public.thumbprint_canonical_json(),
        key.thumbprint_canonical_json()
    );
    let kid = base64url::encode(&Sha256::digest(public.thumbprint_canonical_json()));
    assert_eq!(key.kid.as_deref(), Some(kid.as_str()));
    let public = Jwk::from_json(public.to_json().as_bytes()).unwrap();
    let vk = VerifyingKey::<A>::from_jwk(&public).unwrap();
    assert!(SigningKey::<A>::from_jwk(&public).is_err());
    let mut truncated = public.clone();
    let JwkParams::Akp(params) = &mut truncated.key else {
        unreachable!()
    };
    params.public.pop();
    assert!(VerifyingKey::<A>::from_jwk(&truncated).is_err());
    let validation = NoValidation::dangerous_no_validation();
    let (header, rest) = jws.split_once('.').unwrap();
    let (_, signature) = rest.split_once('.').unwrap();
    let tampered = format!("{header}.e30.{signature}")
        .parse::<CompactJws<A>>()
        .unwrap();
    assert!(tampered.verify(&vk, &validation).is_err());

    let claims = jws
        .parse::<CompactJws<A>>()
        .unwrap()
        .verify(&vk, &validation)
        .unwrap()
        .claims;
    assert_eq!(
        claims.0,
        "It’s a dangerous business, Frodo, going out your door."
    );
    let signed = UnsignedToken::<A, _>::new(claims).sign(&sk).unwrap();
    let peer_key = VerifyingKey::<B>::from_jwk(&vk.to_jwk()).unwrap();
    signed
        .to_string()
        .parse::<CompactJws<B>>()
        .unwrap()
        .verify(&peer_key, &validation)
        .unwrap();

    let mut restricted = key.clone();
    restricted.key_ops = Some(vec![no_way_jose_core::jwk::KeyOp::Verify]);
    let restricted = Jwk::from_json(restricted.to_json().as_bytes()).unwrap();
    assert!(SigningKey::<A>::from_jwk(&restricted).is_err());
    assert!(VerifyingKey::<A>::from_jwk(&restricted).is_ok());
    let mut bad = key.clone();
    bad.alg = None;
    assert!(Jwk::from_json(bad.to_json().as_bytes()).is_err());
    assert!(SigningKey::<A>::from_jwk(&bad).is_err());
    bad.alg = Some("EdDSA".into());
    assert!(VerifyingKey::<A>::from_jwk(&bad).is_err());
    let mut bad = sk.to_jwk();
    let JwkParams::Akp(p) = &mut bad.key else {
        unreachable!()
    };
    p.public[0] ^= 1;
    assert!(SigningKey::<A>::from_jwk(&bad).is_err());
    assert!(VerifyingKey::<A>::from_jwk(&bad).is_err());
    let mut bad = sk.to_jwk();
    let JwkParams::Akp(p) = &mut bad.key else {
        unreachable!()
    };
    p.private.as_mut().unwrap().push(0);
    assert!(SigningKey::<A>::from_jwk(&bad).is_err());
}

#[test]
fn appendix_a1_44() {
    check::<MlDsa44, aws_lc::MlDsa44>(
        include_bytes!("vectors/44.jwk"),
        include_str!("vectors/44.jws"),
    );
    check::<aws_lc::MlDsa44, MlDsa44>(
        include_bytes!("vectors/44.jwk"),
        include_str!("vectors/44.jws"),
    );
}

#[test]
fn appendix_a1_65() {
    check::<MlDsa65, aws_lc::MlDsa65>(
        include_bytes!("vectors/65.jwk"),
        include_str!("vectors/65.jws"),
    );
    check::<aws_lc::MlDsa65, MlDsa65>(
        include_bytes!("vectors/65.jwk"),
        include_str!("vectors/65.jws"),
    );
}

#[test]
fn appendix_a1_87() {
    check::<MlDsa87, aws_lc::MlDsa87>(
        include_bytes!("vectors/87.jwk"),
        include_str!("vectors/87.jws"),
    );
    check::<aws_lc::MlDsa87, MlDsa87>(
        include_bytes!("vectors/87.jwk"),
        include_str!("vectors/87.jws"),
    );
}

#[test]
fn native_key_generation() {
    macro_rules! round_trip {
        ($alg:ident) => {{
            let sk = aws_lc::$alg::generate().unwrap();
            let vk = aws_lc::$alg::verifying_key(&sk).unwrap();
            let exported = sk.to_jwk();
            let imported = SigningKey::<$alg>::from_jwk(&exported).unwrap();
            assert_eq!(
                $alg::verifying_key(&imported).to_jwk().to_json(),
                vk.to_jwk().to_json()
            );
        }};
    }
    round_trip!(MlDsa44);
    round_trip!(MlDsa65);
    round_trip!(MlDsa87);
}
