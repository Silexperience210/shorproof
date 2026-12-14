# Corpus externe — bitcoin-hashcover/shrincs-native

`vectors.bin` provient de [bitcoin-hashcover/shrincs-native](https://github.com/bitcoin-hashcover/shrincs-native),
commit `60891bd4698bc5211d1e62064d7e04a606443eb8` (2026-12-14), fichier `tests/vectors.bin`.

SHA-256 du fichier : `ebf2bf29f67d9521d776347982c51a95236e262fd2d599ab547d07e8159cbbb6`
(70 499 octets, 21 vecteurs).

## Ce que contient le corpus

Les vecteurs sont engendrés depuis l'implémentation de référence du brouillon de BIP SHRINCS
(`tests/gen_vectors.py` en amont) : les six vecteurs officiels, plus les cas limites — message
vide, contexte de 255 octets, message de 4 Kio, arbre équilibré, profondeur 255.

L'intérêt de ce fichier n'est pas là : les vecteurs **valides** sont déjà couverts par
`tests/shrincs_vectors.rs`, qui reconstruit les fichiers officiels et compare leurs empreintes.
Ce qui est nouveau, c'est le harnais `tests/test_verify.c` de shrincs-native, porté à
l'identique dans `tests/shrincs_native_corpus.rs` : 570 altérations (octets de signature et de
clé publique modifiés, signature tronquée ou surdimensionnée, message et contexte changés) et
des entrées d'API malformées, dont chacun doit être **refusé**.

## Format binaire

Little-endian.

```
uint32 magic = 0x53485256          // 'SHRV'
uint32 count                       // 21
pour chaque vecteur :
    uint32 nom, message, ctx, signature, clé publique, drapeau de bench   // longueurs
    bytes  nom[nom]
    bytes  message[message]
    bytes  ctx[ctx]
    bytes  signature[signature]
    bytes  clé_publique[clé_publique]     // 48 octets
```

## Décompte

`cargo test --release --locked --test shrincs_native_corpus -- --nocapture` :

| Contrôle | Nombre |
|---|---|
| vecteurs valides acceptés | 21 (10 à état, 11 sans état) |
| altérations rejetées | 565 |
| entrées malformées rejetées | 5 |
| **total** | **591** |

591 est exactement le total annoncé par shrincs-native pour son propre harnais
(`make test` : « 591 checks per supported backend ») : les deux harnais comptent les mêmes
vérifications.
