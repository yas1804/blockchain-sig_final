# Blockchain avec signatures ECDSA et EdDSA (M1 SSI, module ARMO)

Étapes A, B, C et D du projet : couche cryptographique écrite from scratch (validée par les
vecteurs officiels puis comparée à la bibliothèque `cryptography`) et blockchain minimale
supportant ECDSA et Ed25519 dans le même réseau ; analyse de sécurité des deux schémas.

## Structure

```
sigcrypto/
  field.py        Euclide étendu, inverse, pow_mod, Barrett, Montgomery, Legendre, Tonelli-Shanks, Miller-Rabin
  weierstrass.py  coordonnées affines (référence) et jacobiennes (mul, mul_add de Shamir) ; secp256k1, P-256 (vecteurs RFC 6979 uniquement), courbe jouet y^2=x^3+2x+2 mod 17
  edwards.py      Ed25519, coordonnées étendues, formule d'addition unifiée et complète
  ecdsa.py        RFC 6979, signature low-s, vérification complète
  eddsa.py        Ed25519 (RFC 8032), vérification avec cofacteur et contrôle S < L
  scheme.py       interface SignatureScheme (keygen, public_key, sign, verify) pour la blockchain
  reference.py    mêmes interfaces avec la bibliothèque `cryptography`
blockchain/       étape C
  transaction.py  6 champs, message signé = champs 1 à 5 (avec séparation de domaine), txid
  merkle.py       racine, preuves d'appartenance ; feuille/nœud séparés, nœud impair promu (pas dupliqué)
  block.py        en-tête (hash précédent, racine de Merkle, nonce de minage), preuve de travail
  chain.py        état (soldes, nonces de compte), validation de bloc et de chaîne, mempool, minage
demo_chain.py     démo : deux schémas, preuve de Merkle, rejeu, falsification
bench/            étape E : benchmarks (benchmarks.py) et résultats (RESULTS.md, CSV, JSON, graphiques PNG)
tests/            tests unitaires (crypto + blockchain)
```

## Lancer les tests

```
pip install -r requirements.txt   # optionnel : seulement pour tests/test_reference.py
python3 -m unittest discover -s tests -t . -v
```

`tests/test_reference.py` est ignoré si `cryptography` n'est pas installée.

## Vecteurs de test couverts

- RFC 6979, annexe A.2.5 (P-256, SHA-256, messages « sample » et « test ») : nonce k, r et s.
- secp256k1 avec RFC 6979 et SHA-256 (clé 1, « Satoshi Nakamoto »), signature low-s.
- RFC 8032, section 7.1 : tests 1, 2, 3, 1024 et « SHA(abc) » (clé publique et signature identiques octet pour octet).
- Google Wycheproof v0.9rc5 : Ed25519 (210 cas) et ECDSA secp256k1/SHA-256 (476 cas, DER strict), dans `tests/vectors/`.
- Comparaison avec OpenSSL (`cryptography`) : clés, signatures déterministes et vérifications croisées.
- Exemple du rapport sur la courbe jouet : d = 7, z = 10, k = 3 donne (10, 14).

## Règles de la blockchain (étape C)

- Modèle de comptes : solde par clé publique, alimenté par la récompense de minage (50 par bloc).
- Une transaction doit porter `dernier_nonce_du_compte + 1` : le rejeu est refusé.
- Le type de schéma est dans le message signé ; la longueur de la clé doit correspondre au schéma.
- Signatures malléables refusées (ECDSA : low-s ; Ed25519 : S < L) : le txid d'une transaction ne peut pas être modifié par un tiers.
- Un bloc est refusé si : index, hash précédent, difficulté, preuve de travail, racine de Merkle, horodatage (>= précédent, <= maintenant + 2 h), clé du mineur ou une transaction est invalide.
- `Blockchain.is_valid()` revalide toute la chaîne depuis la genèse ; `from_json` refuse une chaîne invalide.
- Difficulté = nombre de zéros hexadécimaux en tête du hash (16^N essais en moyenne).

Limites assumées : une seule chaîne (pas de réseau ni de règle de la chaîne la plus longue), pas de frais de transaction, difficulté fixe, genèse sans allocation (les fonds viennent des récompenses).

## Performances

secp256k1 en jacobien est ~9x plus rapide qu'en affine (une seule inversion au lieu d'une par addition), au niveau d'Ed25519. À utiliser pour l'étape E (comparer à implémentation équivalente). Barrett et Montgomery sont fournis et testés mais non utilisés dans le chemin chaud : en Python pur, `%` natif est plus rapide.

## Limites connues (volontaires, à discuter dans le rapport)

- Multiplication scalaire **pas en temps constant** : code pédagogique, vulnérable aux canaux auxiliaires.
- Ed25519 : `eddsa.verify` (brut) accepte une clé de petit ordre ; `scheme.Ed25519.verify` la rejette (`edwards.is_small_order`).
- Ed25519 : vérification cofactored par défaut (RFC 8032 autorise les deux). OpenSSL est cofactorless : sur des clés à composante de torsion les résultats diffèrent. Un réseau doit imposer une seule règle.
- `ecdsa.sign_digest` accepte un nonce explicite pour les démonstrations d'attaque de l'étape D. Ne jamais l'utiliser pour signer.

## Étape D : analyse de sécurité

```
attacks/
  lll.py                réduction de réseau LLL (algorithme entier de Cohen, pas d'arrondi flottant)
  ecdsa_nonce.py         récupération de clé : nonce réutilisé, nonces liés, nonces biaisés (HNP + LLL)
  malleability.py        (r, n-s) en ECDSA et (R, S+L) en EdDSA : équivalents mathématiquement, rejetés par le code
  replay.py               rejeu bloqué par le nonce de compte, pas par le solde
  eddsa_resistance.py     pourquoi le nonce déterministe d'EdDSA empêche ces attaques par construction
demo_attacks.py            démo des 6 scénarios
tests/test_attacks.py      14 tests (preuve que l'attaque réussit SANS la contre-mesure et échoue AVEC)
```

Résultats (`python demo_attacks.py`) :

| Attaque | Entrée | Résultat |
|---|---|---|
| Nonce réutilisé | 2 signatures, même k | clé privée retrouvée |
| Nonces liés (k, k+1, ...) | 2 signatures | clé privée retrouvée |
| Nonces biaisés (HNP + LLL) | 6 signatures, 64 bits de biais (nonce < 2^192) | clé privée retrouvée en < 1 s |
| Malléabilité ECDSA | (r, s) -> (r, n-s) | même équation, rejeté par la règle low-s |
| Malléabilité EdDSA | S -> S + L | même équation, rejeté par S < L |
| Rejeu | solde suffisant pour 2 paiements | réussit sans nonce de compte, échoue avec |

Limite mesurée de l'attaque par nonces biaisés (secp256k1, machine de développement) :
64 bits de biais se résolvent en une fraction de seconde avec 5-6 signatures ; 32 bits de
biais demandent environ 12 signatures et quelques secondes ; en dessous de 16 bits de biais
la réduction devient peu fiable avec un nombre raisonnable de signatures. Cette limite n'est
pas une borne théorique de l'algorithme HNP, seulement ce qui a été observé ici.

RFC 6979 (déjà utilisé par `sigcrypto.ecdsa.sign`) élimine ces trois attaques : le nonce est
dérivé de la clé privée et du hash du message, jamais aléatoire ni contrôlable de l'extérieur.
`faulty_sign` (dans `attacks/ecdsa_nonce.py`) impose un nonce choisi pour simuler une
implémentation défaillante ; il ne doit jamais servir à signer une vraie transaction.

## Étape E : évaluation expérimentale

```
python3 -m bench.benchmarks            # ~15 s ; écrit bench/results*.csv|json, bench/RESULTS.md, bench/*.png
python3 -m bench.benchmarks --quick    # test de fumée
```

Mesures : génération de clé publique, signature et vérification (médiane, écart-type, p95) pour
ECDSA/secp256k1 et Ed25519, en from scratch et avec OpenSSL ; tailles des clés, signatures,
transactions et en-têtes ; débit de validation d'un bloc (10, 50, 100 transactions ; 100 % ECDSA,
100 % Ed25519, 50/50). Le minage n'est pas mesuré.

Lecture des résultats (à refaire sur votre machine, les valeurs absolues dépendent du processeur) :

- Dans notre Python pur, ECDSA est plus rapide qu'Ed25519 (signature ×0,55, vérification ×0,70). Ce n'est pas une
  propriété des schémas : `secp256k1` utilise un doublement jacobien dédié et la double
  multiplication de Shamir, alors qu'`edwards.py` emploie la formule unifiée pour doubler aussi, sans optimisation.
- Avec OpenSSL, c'est l'inverse : Ed25519 signe environ 15 fois plus vite et vérifie environ 3 fois plus vite.
- Les tailles sont quasi identiques : signature de 64 octets dans les deux cas, clé publique de 33 contre 32 octets.
- Le coût d'un bloc vient presque entièrement des vérifications de signatures (la racine de Merkle de 100 transactions prend moins de 0,2 ms).
- Les coordonnées jacobiennes accélèrent la génération de clé secp256k1 d'un facteur 9 par rapport aux affines.

Les résultats complets sont dans `bench/RESULTS.md`.
