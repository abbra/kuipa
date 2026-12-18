//! The FreeIPA layout of an IPA-to-IPA trust, as plain data: the trusted
//! domain object (TDO) under `cn=ad,cn=trusts` and the cross-realm
//! principals that are its children.
//!
//! This mirrors `ipaserver/ipa_trust_kdb.py` in FreeIPA (itself a
//! port of `ipasam`'s `ipasam_set_trusted_domain()` and
//! `handle_cross_realm_princs()`), so that FreeIPA and SSSD see the trust
//! as they see an Active Directory one. The TDO is an `ipaTrustObject`
//! of partner type `(2 << 4) | direction` and lives under `cn=ad`.

use kuipa_enroll::trust::TrustDirection;

/// An entry's attributes, as `(name, values)`; values are raw bytes
/// because `ipaNTTrustAuth*` are binary.
pub(crate) type Attrs = Vec<(&'static str, Vec<Vec<u8>>)>;

/// `krbTicketFlags`: disallow all tickets (`IPASAM_DISALLOW_ALL_TIX`).
pub(crate) const KRB_DISALLOW_ALL_TIX: &str = "64";

/// `ipaNTTrustAttributes`: forest transitive.
const TRUST_ATTRIBUTE_FOREST_TRANSITIVE: &str = "8";
/// `LSA_TRUST_TYPE_UPLEVEL`.
const TRUST_TYPE_UPLEVEL: &str = "1";
/// `LSA_TRUST_AUTH_TYPE_CLEAR`.
const TRUST_AUTH_TYPE_CLEAR: u32 = 2;
/// `ipaNTSupportedEncryptionTypes`: AES128 | AES256, plus RC4 unless FIPS.
const LSA_ENCTYPES: u32 = 0x08 | 0x10;
const LSA_ENCTYPE_RC4: u32 = 0x04;
/// Seconds between 1601-01-01 and the Unix epoch.
const NT_EPOCH_OFFSET: u64 = 11_644_473_600;

fn attr<'a>(
    name: &'static str,
    values: impl IntoIterator<Item = &'a str>,
) -> (&'static str, Vec<Vec<u8>>) {
    (
        name,
        values.into_iter().map(|v| v.as_bytes().to_vec()).collect(),
    )
}

/// Whether the system is in FIPS mode, as `ipasam` checks it.
pub(crate) fn fips_enabled() -> bool {
    std::fs::read_to_string("/proc/sys/crypto/fips_enabled").is_ok_and(|s| s.trim() == "1")
}

/// The `NetBIOS` name of a DNS name: its first label, upper-cased, with
/// anything but `A-Z`, `0-9` and `-` dropped, at most 15 characters (as
/// `adtrustinstance.make_netbios_name`).
pub(crate) fn make_netbios_name(name: &str) -> String {
    name.split('.')
        .next()
        .unwrap_or_default()
        .to_uppercase()
        .chars()
        .filter(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == '-')
        .take(15)
        .collect()
}

/// NDR `trustAuthInOutBlob` holding `secret` as the one current CLEAR
/// password, last updated at `unix_time`: what `ipasam` stores in
/// `ipaNTTrustAuthIncoming` / `ipaNTTrustAuthOutgoing`.
pub(crate) fn trust_auth_blob(secret: &str, unix_time: u64) -> Vec<u8> {
    let password: Vec<u8> = secret.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let mut info = ((unix_time + NT_EPOCH_OFFSET) * 10_000_000)
        .to_le_bytes()
        .to_vec();
    info.extend(TRUST_AUTH_TYPE_CLEAR.to_le_bytes());
    info.extend(
        u32::try_from(password.len())
            .expect("a trust secret is short")
            .to_le_bytes(),
    );
    info.extend(password);
    info.resize(info.len().next_multiple_of(4), 0);
    // `previous_offset` is the whole size: the previous array is empty.
    let previous = u32::try_from(12 + info.len()).expect("a trust secret is short");
    let mut blob = 1u32.to_le_bytes().to_vec(); // count
    blob.extend(12u32.to_le_bytes()); // current_offset
    blob.extend(previous.to_le_bytes());
    blob.extend(info);
    blob
}

/// What the TDO of the remote domain is built from: `remote_domain`
/// (lower case) and its `NetBIOS` name, `secret` as the text the krbtgt keys
/// derive from, the gid of the fallback primary group, and the partner's
/// domain SID where it has one.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Tdo<'a> {
    pub(crate) remote_domain: &'a str,
    pub(crate) remote_flat: &'a str,
    pub(crate) secret: &'a str,
    pub(crate) fallback_gid: u32,
    pub(crate) sid: Option<&'a str>,
    pub(crate) direction: TrustDirection,
    pub(crate) fips: bool,
    pub(crate) unix_time: u64,
}

/// The attributes of the TDO described by `tdo`.
pub(crate) fn tdo_attributes(tdo: &Tdo) -> Attrs {
    let Tdo {
        remote_domain,
        remote_flat,
        secret,
        fallback_gid,
        sid,
        direction,
        fips,
        unix_time,
    } = *tdo;
    let enctypes = if fips {
        LSA_ENCTYPES
    } else {
        LSA_ENCTYPES | LSA_ENCTYPE_RC4
    };
    let blob = trust_auth_blob(secret, unix_time);
    let mut attrs = vec![
        attr(
            "objectClass",
            [
                "ipaNTTrustedDomain",
                "ipaIDobject",
                "posixAccount",
                "ipaTrustObject",
            ],
        ),
        attr("cn", [remote_domain]),
        attr("uid", [format!("{remote_flat}$").as_str()]),
        attr("uidNumber", ["-1"]),
        attr("gidNumber", [fallback_gid.to_string().as_str()]),
        attr("homeDirectory", ["/dev/null"]),
        attr("ipaNTFlatName", [remote_flat]),
        attr("ipaNTTrustPartner", [remote_domain]),
        attr("ipaNTTrustType", [TRUST_TYPE_UPLEVEL]),
        attr("ipaNTTrustAttributes", [TRUST_ATTRIBUTE_FOREST_TRANSITIVE]),
        attr(
            "ipaNTTrustDirection",
            [(direction as u8).to_string().as_str()],
        ),
        attr("ipaNTTrustPosixOffset", ["0"]),
        attr(
            "ipaNTSupportedEncryptionTypes",
            [enctypes.to_string().as_str()],
        ),
        ("ipaNTTrustAuthIncoming", vec![blob.clone()]),
        ("ipaNTTrustAuthOutgoing", vec![blob]),
        attr(
            "ipaPartnerTrustType",
            [(32 + direction as u8).to_string().as_str()],
        ),
    ];
    // FreeIPA's KDC checks the PAC of the partner's tickets against it.
    if let Some(sid) = sid {
        attrs.push(attr("ipaNTTrustedDomainSID", [sid]));
    }
    attrs
}

/// A cross-realm principal of the trust.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct TrustPrincipal {
    pub(crate) name: String,
    pub(crate) alias: Option<String>,
    /// Tickets are disallowed: the principal only holds a key.
    pub(crate) disabled: bool,
    /// The trust agents and admins may read the key.
    pub(crate) agent_permission: bool,
}

/// Cross-realm principals for the selected local direction.
pub(crate) fn trust_principals(
    local_realm: &str,
    local_flat: &str,
    remote_realm: &str,
    remote_flat: &str,
    direction: TrustDirection,
) -> Vec<TrustPrincipal> {
    let principal =
        |name: String, alias: Option<String>, disabled, agent_permission| TrustPrincipal {
            name,
            alias,
            disabled,
            agent_permission,
        };
    let mut principals = vec![
        principal(
            format!("krbtgt/{local_realm}@{remote_realm}"),
            None,
            false,
            false,
        ),
        // The remote trust agents read this key; no tickets on our side.
        principal(
            format!("krbtgt/{local_flat}@{remote_realm}"),
            Some(format!("{local_flat}$@{remote_realm}")),
            true,
            true,
        ),
        principal(
            format!("krbtgt/{remote_realm}@{local_realm}"),
            None,
            false,
            false,
        ),
        principal(
            format!("krbtgt/{remote_flat}@{local_realm}"),
            Some(format!("{remote_flat}$@{local_realm}")),
            false,
            false,
        ),
    ];
    match direction {
        TrustDirection::Inbound => {
            principals.truncate(2);
        }
        TrustDirection::Outbound => {
            principals.drain(..2);
        }
        TrustDirection::Both => {}
    }
    principals
}

/// The attributes of a new principal entry.
pub(crate) fn principal_attrs(p: &TrustPrincipal, basedn: &str) -> Attrs {
    let mut classes = vec![
        "top",
        "krbPrincipal",
        "krbPrincipalAux",
        "krbTicketPolicyAux",
    ];
    if p.agent_permission {
        classes.push("ipaAllowedOperations");
    }
    let mut attrs = vec![
        attr("objectClass", classes),
        attr(
            "krbPrincipalName",
            std::iter::once(p.name.as_str()).chain(p.alias.as_deref()),
        ),
        attr("krbCanonicalName", [p.name.as_str()]),
    ];
    if p.disabled {
        attrs.push(attr("krbTicketFlags", [KRB_DISALLOW_ALL_TIX]));
    }
    if p.agent_permission {
        attrs.push(attr(
            "ipaAllowedToPerform;read_keys",
            [
                format!("cn=adtrust agents,cn=sysaccounts,cn=etc,{basedn}").as_str(),
                format!("cn=trust admins,cn=groups,cn=accounts,{basedn}").as_str(),
            ],
        ));
    }
    attrs
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fmt::Write as _;

    const SECRET: &str = "c2VjcmV0LXNlY3JldA";

    fn text(attrs: &Attrs, name: &str) -> Vec<String> {
        attrs
            .iter()
            .find(|(n, _)| *n == name)
            .unwrap_or_else(|| panic!("no {name}"))
            .1
            .iter()
            .map(|v| String::from_utf8(v.clone()).unwrap())
            .collect()
    }

    // `encode_trust_auth_blob("c2VjcmV0LXNlY3JldA")` of ipa_trust_kdb.py
    // with `time.time` patched to 1700000000.
    const BLOB: &str = "010000000c0000004000000000006dc64717da0102000000240000006300320056006a0063006d00560030004c0058004e006c00590033004a006c0064004100";

    fn hex(b: &[u8]) -> String {
        b.iter().fold(String::new(), |mut s, b| {
            write!(s, "{b:02x}").unwrap();
            s
        })
    }

    #[test]
    fn blob_matches_the_reference() {
        assert_eq!(hex(&trust_auth_blob(SECRET, 1_700_000_000)), BLOB);
    }

    #[test]
    fn both_sides_name_the_trust_accounts_alike_with_custom_names() {
        // A's trust account on B's KDC is what A's keytab holds, and what
        // B's own record of A names: one flat name each, even when neither
        // is the DNS label.
        let (a_flat, b_flat) = ("LABROOT.X", "LABSUB1");
        let on_a = trust_principals("A.TEST", a_flat, "B.TEST", b_flat, TrustDirection::Both);
        let on_b = trust_principals("B.TEST", b_flat, "A.TEST", a_flat, TrustDirection::Both);
        // A's local-flat principal lives in B's realm, as B's remote-flat one.
        let id = |p: &TrustPrincipal| (p.name.clone(), p.alias.clone());
        assert_eq!(id(&on_a[1]), id(&on_b[3]));
        assert_eq!(id(&on_a[3]), id(&on_b[1]));
        assert_eq!(on_a[1].alias.as_deref(), Some("LABROOT.X$@B.TEST"));
    }

    #[test]
    fn netbios_names_match_the_reference() {
        assert_eq!(make_netbios_name("a-b_c.test"), "A-BC");
        assert_eq!(
            make_netbios_name("averyveryverylongname1.x"),
            "AVERYVERYVERYLO"
        );
        assert_eq!(make_netbios_name("B.TEST"), "B");
    }

    /// The common TDO of these tests; each overrides what it exercises.
    fn tdo() -> Tdo<'static> {
        Tdo {
            remote_domain: "b.test",
            remote_flat: "B",
            secret: SECRET,
            fallback_gid: 0,
            sid: None,
            direction: TrustDirection::Both,
            fips: false,
            unix_time: 0,
        }
    }

    #[test]
    fn tdo_matches_the_reference() {
        // tdo_attributes("b.test", "B", SECRET, 3, False, 0) of the
        // reference (not FIPS: mask 28), plus this layout's additions.
        // The reference has no SID attribute: `ipaNTTrustedDomainSID` is
        // this layout's, and absent here as without a SID.
        let attrs = tdo_attributes(&Tdo {
            unix_time: 1_700_000_000,
            ..tdo()
        });
        let expect: [(&str, &[&str]); 14] = [
            (
                "objectClass",
                &[
                    "ipaNTTrustedDomain",
                    "ipaIDobject",
                    "posixAccount",
                    "ipaTrustObject",
                ],
            ),
            ("cn", &["b.test"]),
            ("uid", &["B$"]),
            ("uidNumber", &["-1"]),
            ("gidNumber", &["0"]),
            ("homeDirectory", &["/dev/null"]),
            ("ipaNTFlatName", &["B"]),
            ("ipaNTTrustPartner", &["b.test"]),
            ("ipaNTTrustType", &["1"]),
            ("ipaNTTrustAttributes", &["8"]),
            ("ipaNTTrustDirection", &["3"]),
            ("ipaNTTrustPosixOffset", &["0"]),
            ("ipaNTSupportedEncryptionTypes", &["28"]),
            ("ipaPartnerTrustType", &["35"]),
        ];
        for (name, values) in expect {
            assert_eq!(text(&attrs, name), values, "{name}");
        }
        for name in ["ipaNTTrustAuthIncoming", "ipaNTTrustAuthOutgoing"] {
            let (_, v) = attrs.iter().find(|(n, _)| *n == name).unwrap();
            assert_eq!(v.len(), 1);
            assert_eq!(hex(&v[0]), BLOB, "{name}");
        }
        assert_eq!(attrs.len(), 16);
    }

    #[test]
    fn the_partner_sid_is_an_attribute() {
        let sid = "S-1-5-21-1-2-3";
        let attrs = tdo_attributes(&Tdo {
            sid: Some(sid),
            ..tdo()
        });
        assert_eq!(text(&attrs, "ipaNTTrustedDomainSID"), [sid]);
        assert_eq!(attrs.len(), 17);
    }

    #[test]
    fn fips_drops_rc4() {
        let attrs = tdo_attributes(&Tdo {
            fallback_gid: 7,
            fips: true,
            ..tdo()
        });
        assert_eq!(text(&attrs, "ipaNTSupportedEncryptionTypes"), ["24"]);
        assert_eq!(text(&attrs, "gidNumber"), ["7"]);
    }

    #[test]
    fn principals_match_the_reference() {
        // trust_principals("A.TEST", "A", "B.TEST", "B", 3, SECRET)
        let p = |name: &str, alias: Option<&str>, disabled, agent_permission| TrustPrincipal {
            name: name.into(),
            alias: alias.map(Into::into),
            disabled,
            agent_permission,
        };
        assert_eq!(
            trust_principals("A.TEST", "A", "B.TEST", "B", TrustDirection::Both),
            [
                p("krbtgt/A.TEST@B.TEST", None, false, false),
                p("krbtgt/A@B.TEST", Some("A$@B.TEST"), true, true),
                p("krbtgt/B.TEST@A.TEST", None, false, false),
                p("krbtgt/B@A.TEST", Some("B$@A.TEST"), false, false),
            ]
        );
    }

    #[test]
    fn one_way_directions_select_only_their_principals() {
        let both = trust_principals("A.TEST", "A", "B.TEST", "B", TrustDirection::Both);
        for (direction, expected, partner_type) in [
            (TrustDirection::Inbound, &both[..2], "33"),
            (TrustDirection::Outbound, &both[2..], "34"),
        ] {
            assert_eq!(
                trust_principals("A.TEST", "A", "B.TEST", "B", direction),
                expected
            );
            let attrs = tdo_attributes(&Tdo { direction, ..tdo() });
            assert_eq!(
                text(&attrs, "ipaNTTrustDirection"),
                [(direction as u8).to_string()]
            );
            assert_eq!(text(&attrs, "ipaPartnerTrustType"), [partner_type]);
        }
    }

    #[test]
    fn agent_principal_attributes() {
        let ps = trust_principals("A.TEST", "A", "B.TEST", "B", TrustDirection::Both);
        let basedn = "dc=a,dc=test";
        let agent = principal_attrs(&ps[1], basedn);
        assert_eq!(
            text(&agent, "objectClass"),
            [
                "top",
                "krbPrincipal",
                "krbPrincipalAux",
                "krbTicketPolicyAux",
                "ipaAllowedOperations"
            ]
        );
        assert_eq!(
            text(&agent, "krbPrincipalName"),
            ["krbtgt/A@B.TEST", "A$@B.TEST"]
        );
        assert_eq!(text(&agent, "krbCanonicalName"), ["krbtgt/A@B.TEST"]);
        assert_eq!(text(&agent, "krbTicketFlags"), ["64"]);
        assert_eq!(
            text(&agent, "ipaAllowedToPerform;read_keys"),
            [
                "cn=adtrust agents,cn=sysaccounts,cn=etc,dc=a,dc=test",
                "cn=trust admins,cn=groups,cn=accounts,dc=a,dc=test"
            ]
        );
        let plain = principal_attrs(&ps[0], basedn);
        assert_eq!(plain.len(), 3);
        assert_eq!(text(&plain, "krbPrincipalName"), ["krbtgt/A.TEST@B.TEST"]);
    }
}
