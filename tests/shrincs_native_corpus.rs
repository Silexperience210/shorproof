//! Corpus de vecteurs de `bitcoin-hashcover/shrincs-native`
//! (github.com/bitcoin-hashcover/shrincs-native).
//!
//! Le fichier `tests/vectors.bin` est engendré depuis l'implémentation de référence du
//! brouillon de BIP SHRINCS ; le harnais `tests/test_verify.c` en tire, pour chaque vecteur,
//! une série de tests négatifs : octets de signature modifiés aux positions critiques,
//! signature tronquée puis surdimensionnée, octets de la clé publique modifiés, message
//! modifié, contexte remplacé, puis des entrées d'API malformées.
//!
//! Ce que ce test apporte, et que les vecteurs officiels ne donnent pas : la preuve que le
//! vérificateur **rejette** ce qu'il doit rejeter. `shrincs_vectors.rs` établit la
//! conformité sur des signatures valides ; les cas négatifs sont le reste du contrat.
//!
//! Format binaire (little-endian), voir leur `tests/gen_vectors.py` :
//!   uint32 magic = 0x53485256 ('SHRV'), uint32 count, puis pour chaque vecteur :
//!   six uint32 (nom, message, ctx, signature, clé publique, drapeau de bench) suivis
//!   des octets correspondants.

use shorproof::shrincs;

struct Vecteur {
    nom: String,
    msg: Vec<u8>,
    ctx: Vec<u8>,
    sig: Vec<u8>,
    pk: Vec<u8>,
    _bench: bool,
}

fn u32_le(d: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([d[i], d[i + 1], d[i + 2], d[i + 3]])
}

fn charger() -> Vec<Vecteur> {
    let chemin = format!(
        "{}/tests/data/shrincs-native/vectors.bin",
        env!("CARGO_MANIFEST_DIR")
    );
    let d = std::fs::read(&chemin).expect("vectors.bin absent");
    assert_eq!(u32_le(&d, 0), 0x5348_5256, "magic SHRV attendu");
    let n = u32_le(&d, 4) as usize;

    let mut pos = 8;
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let l_nom = u32_le(&d, pos) as usize;
        let l_msg = u32_le(&d, pos + 4) as usize;
        let l_ctx = u32_le(&d, pos + 8) as usize;
        let l_sig = u32_le(&d, pos + 12) as usize;
        let l_pk = u32_le(&d, pos + 16) as usize;
        let _bench = u32_le(&d, pos + 20) != 0;
        pos += 24;

        let mut tranche = |l: usize| -> Vec<u8> {
            let v = d[pos..pos + l].to_vec();
            pos += l;
            v
        };
        let nom = String::from_utf8(tranche(l_nom)).expect("nom non utf8");
        let msg = tranche(l_msg);
        let ctx = tranche(l_ctx);
        let sig = tranche(l_sig);
        let pk = tranche(l_pk);
        assert_eq!(
            pk.len(),
            48,
            "vecteur {i} ({nom}): clé publique de {} octets",
            pk.len()
        );
        out.push(Vecteur {
            nom,
            msg,
            ctx,
            sig,
            pk,
            _bench,
        });
    }
    assert_eq!(pos, d.len(), "octets non consommés dans vectors.bin");
    out
}

fn verifie(msg: &[u8], sig: &[u8], ctx: &[u8], pk: &[u8]) -> bool {
    shrincs::verify(msg, sig, ctx, pk)
}

/// 1. Tous les vecteurs valides doivent être acceptés. Le corpus contient les six vecteurs
///    officiels du brouillon de BIP, plus les cas limites : message vide, contexte de
///    255 octets, message de 4 Kio, arbre équilibré, profondeur 255.
#[test]
fn corpus_shrincs_native_vecteurs_valides() {
    let vs = charger();
    assert_eq!(vs.len(), 21, "21 vecteurs attendus, {} lus", vs.len());

    let mut etat = 0usize;
    let mut sans_etat = 0usize;
    for v in &vs {
        assert!(
            verifie(&v.msg, &v.sig, &v.ctx, &v.pk),
            "vecteur valide refusé : {} ({} octets de signature)",
            v.nom,
            v.sig.len()
        );
        if v.sig.len() < 1000 {
            etat += 1;
        } else {
            sans_etat += 1;
        }
    }
    assert!(
        etat > 0 && sans_etat > 0,
        "à état {etat} / sans état {sans_etat}"
    );
    println!("21 vecteurs valides acceptés ({etat} à état, {sans_etat} sans état)");
}

/// 2. Les tests négatifs du harnais : chaque altération doit faire refuser la signature.
#[test]
fn corpus_shrincs_native_altérations() {
    let vs = charger();
    let mut checks = 0usize;

    for v in &vs {
        // Octets de signature modifiés aux positions critiques : en-tête, compteurs,
        // racines, quart / moitié / trois-quarts du corps.
        let flips: [usize; 14] = [
            0,
            1,
            8,
            16,
            17,
            18,
            19,
            20,
            64,
            128,
            v.sig.len() / 4,
            v.sig.len() / 2,
            (3 * v.sig.len()) / 4,
            v.sig.len() - 1,
        ];
        for (k, &pos) in flips.iter().enumerate() {
            if pos >= v.sig.len() {
                continue;
            }
            let mut sig = v.sig.clone();
            sig[pos] ^= 1u8 << (k & 7);
            checks += 1;
            assert!(
                !verifie(&v.msg, &sig, &v.ctx, &v.pk),
                "octet de signature {pos} modifié accepté : {}",
                v.nom
            );
        }

        // Signature tronquée, puis surdimensionnée d'un octet nul.
        checks += 2;
        assert!(
            !verifie(&v.msg, &v.sig[..v.sig.len() - 1], &v.ctx, &v.pk),
            "signature tronquée acceptée : {}",
            v.nom
        );
        let mut plus = v.sig.clone();
        plus.push(0);
        assert!(
            !verifie(&v.msg, &plus, &v.ctx, &v.pk),
            "signature surdimensionnée acceptée : {}",
            v.nom
        );

        // Octets de la clé publique modifiés : pk_seed, sl_root, sf_root.
        for &pos in &[0usize, 15, 16, 24, 31, 32, 40, 47] {
            let mut pk = v.pk.clone();
            pk[pos] ^= 0x04;
            checks += 1;
            assert!(
                !verifie(&v.msg, &v.sig, &v.ctx, &pk),
                "octet de clé publique {pos} modifié accepté : {}",
                v.nom
            );
        }

        // Message modifié : premier puis dernier octet. Un vecteur à message vide reçoit
        // un message d'un octet.
        if !v.msg.is_empty() {
            let mut m = v.msg.clone();
            m[0] ^= 0x80;
            checks += 1;
            assert!(
                !verifie(&m, &v.sig, &v.ctx, &v.pk),
                "msg[0] modifié accepté : {}",
                v.nom
            );
            let mut m2 = v.msg.clone();
            let fin = m2.len() - 1;
            m2[fin] ^= 0x01;
            checks += 1;
            assert!(
                !verifie(&m2, &v.sig, &v.ctx, &v.pk),
                "msg[dernier] modifié accepté : {}",
                v.nom
            );
        } else {
            checks += 1;
            assert!(
                !verifie(&[0u8], &v.sig, &v.ctx, &v.pk),
                "message non vide accepté sur un vecteur à message vide : {}",
                v.nom
            );
        }

        // Contexte remplacé.
        checks += 1;
        assert!(
            !verifie(&v.msg, &v.sig, b"xyz!", &v.pk),
            "contexte erroné accepté : {}",
            v.nom
        );
    }

    println!("{checks} altérations toutes rejetées");
    assert!(
        checks >= 550,
        "seulement {checks} altérations — harnais incomplet ?"
    );
}

/// 3. Entrées d'API malformées, comme le harnais d'origine : contexte hors limite, taille
///    de clé publique fausse, signature vide, index de feuille hors de l'arbre.
#[test]
fn corpus_shrincs_native_entrees_malformees() {
    let vs = charger();
    let v = &vs[0];

    // Contexte de 256 octets (la limite du protocole est 255).
    assert!(
        !verifie(&v.msg, &v.sig, &[0u8; 256], &v.pk),
        "contexte de 256 octets accepté"
    );
    // Clé publique de 47 puis 49 octets.
    assert!(
        !verifie(&v.msg, &v.sig, &v.ctx, &v.pk[..47]),
        "clé publique de 47 octets acceptée"
    );
    let mut pk49 = v.pk.clone();
    pk49.push(0);
    assert!(
        !verifie(&v.msg, &v.sig, &v.ctx, &pk49),
        "clé publique de 49 octets acceptée"
    );
    // Signature vide.
    assert!(
        !verifie(&v.msg, &[], &v.ctx, &v.pk),
        "signature vide acceptée"
    );

    // Index de feuille hors de l'arbre : indicateur 254 (profondeur 1) et index 2, qui
    // n'existe pas dans un arbre de deux feuilles.
    let mut sig = v.sig.clone();
    assert!(
        sig.len() >= 18,
        "le premier vecteur doit être une signature à état"
    );
    sig[0] = 254;
    sig[17] = 2;
    assert!(
        !verifie(&v.msg, &sig, &v.ctx, &v.pk),
        "index de feuille hors bornes accepté"
    );
}
