# Résultats de l'évaluation expérimentale (étape E)

Python 3.15.0, Windows-11-10.0.22000-SP0, 4 cœur(s). Médianes en millisecondes.

## Temps par opération

| Schéma | Implémentation | Opération | Médiane (ms) | Écart-type (ms) | Opérations/s |
|---|---|---|---|---|---|
| ecdsa-secp256k1 | from scratch | keygen | 1.751 | 0.174 | 571 |
| ecdsa-secp256k1 | from scratch | sign | 1.849 | 0.234 | 541 |
| ecdsa-secp256k1 | from scratch | verify | 2.721 | 0.081 | 367 |
| ed25519 | from scratch | keygen | 1.629 | 0.485 | 614 |
| ed25519 | from scratch | sign | 3.304 | 0.266 | 303 |
| ed25519 | from scratch | verify | 4.051 | 0.095 | 247 |
| ecdsa-secp256k1 | OpenSSL | keygen | 0.830 | 0.196 | 1205 |
| ecdsa-secp256k1 | OpenSSL | sign | 1.265 | 0.196 | 790 |
| ecdsa-secp256k1 | OpenSSL | verify | 0.418 | 0.051 | 2393 |
| ed25519 | OpenSSL | keygen | 0.038 | 0.003 | 26247 |
| ed25519 | OpenSSL | sign | 0.072 | 0.018 | 13966 |
| ed25519 | OpenSSL | verify | 0.102 | 0.004 | 9766 |
| ecdsa-secp256k1 | from scratch (affine) | keygen | 20.263 | 0.992 | 49 |

## Ed25519 contre ECDSA (from scratch)

| Opération | ECDSA (ms) | Ed25519 (ms) | ECDSA / Ed25519 |
|---|---|---|---|
| keygen | 1.751 | 1.629 | 1.07 |
| sign | 1.849 | 3.304 | 0.56 |
| verify | 2.721 | 4.051 | 0.67 |

## From scratch contre OpenSSL

| Schéma | Opération | Scratch (ms) | OpenSSL (ms) | Facteur |
|---|---|---|---|---|
| ecdsa-secp256k1 | keygen | 1.751 | 0.8298 | ×2 |
| ecdsa-secp256k1 | sign | 1.849 | 1.2654 | ×1 |
| ecdsa-secp256k1 | verify | 2.721 | 0.4178 | ×7 |
| ed25519 | keygen | 1.629 | 0.0381 | ×43 |
| ed25519 | sign | 3.304 | 0.0716 | ×46 |
| ed25519 | verify | 4.051 | 0.1024 | ×40 |

Avec OpenSSL, ECDSA signe avec un nonce aléatoire ; en from scratch il est dérivé par RFC 6979 (HMAC), ce qui ajoute un coût.

Coordonnées jacobiennes contre affines (keygen secp256k1) : 20.26 ms contre 1.75 ms, soit ×11.6.

## Tailles (octets)

| Schéma | Clé privée | Clé publique | Signature | Transaction (binaire) | Transaction (JSON) |
|---|---|---|---|---|---|
| ecdsa-secp256k1 | 32 | 33 | 64 | 179 | 360 |
| ed25519 | 32 | 32 | 64 | 170 | 350 |

En-tête de bloc : 90 octets (genèse, sans clé de mineur).

## Débit de validation d'un bloc

| Contenu | Transactions | Temps (s) | Tx/s | ms/tx | Racine de Merkle (ms) |
|---|---|---|---|---|---|
| 100 % ECDSA | 10 | 0.029 | 345.1 | 2.90 | 0.03 |
| 100 % Ed25519 | 10 | 0.042 | 238.0 | 4.20 | 0.03 |
| 50/50 | 10 | 0.035 | 284.0 | 3.52 | 0.03 |
| 100 % ECDSA | 50 | 0.143 | 349.7 | 2.86 | 0.15 |
| 100 % Ed25519 | 50 | 0.198 | 252.5 | 3.96 | 0.13 |
| 50/50 | 50 | 0.169 | 296.0 | 3.38 | 0.15 |
| 100 % ECDSA | 100 | 0.281 | 356.0 | 2.81 | 0.30 |
| 100 % Ed25519 | 100 | 0.417 | 239.9 | 4.17 | 0.30 |
| 50/50 | 100 | 0.353 | 283.5 | 3.53 | 0.31 |

La validation d'un bloc est dominée par la vérification des signatures ; le calcul de la racine de Merkle est négligeable. Le minage (preuve de travail) n'est pas inclus.
