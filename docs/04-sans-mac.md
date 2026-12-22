# Workflow sans Mac (Linux / Windows)

*Environnement : Linux (principal, xtool-beta installé) + Windows. Aucun Mac.
Dernière mise à jour : 2026-12-22 (IA 3).*

## 1. Chaîne d'outils validée

| Outil | Rôle | État |
|---|---|---|
| `xtool-beta` 2.0.0-beta.5 | Compilation + signature + installation d'apps iOS depuis Linux | ✅ installé (`/usr/local/bin/xtool-beta`), compte dev gratuit configuré |
| `img4tool` (xerub) | Extraction/validation d'images img4 (kernelcache, sptm…) | ✅ compilé et testé (`/tmp/img4tool/…`) |
| `lab/fileset_extract.py` | Sort un composant (CoreTrust, AMFI…) d'un noyau « fileset » récent | ✅ créé en session précédente (sur machine Linux — à importer) |
| `hotd0g` (poc) | App test sandbox/containers via VoiceShortcuts.xpc | ✅ buildée (`research/upstream/hotd0g/poc/xtool/hotd0g.app`), testée sur 13 Pro |
| `ipsw` (blacktop) | Extraction IPSW **et déchiffrement `.aea`** | 🔓 **à installer** — voir § 3 |
| Ghidra | Reverse kernelcache / CoreTrust / backupd | à utiliser (install ?) |

Installation `ipsw` sur Linux (une seule fois) :

```bash
# binary releases : https://github.com/blacktop/ipsw/releases
# ou via go :
go install github.com/blacktop/ipsw/cmd/ipsw@latest
ipsw version
```

## 2. IPSW en place

```
lab/13pro/
  27.3/            # IPSW 27.3 (24C69) extrait
  27.3.1/          # IPSW 27.3.1 (24C101) extrait
  extracted/27.3_24C69/kernel/kernelcache.macho   (67 Mo, arm64e)
  extracted/27.3_24C69/firmware/sptm.bin          (1,2 Mo)
  extracted/27.3_24C69/firmware/txm.bin           (0,5 Mo)
  kexts/          # CoreTrust + AMFI des 8 versions (17.0 → 27.4b1)
```

Le diff noyau/SPTM/TXM 27.3 ↔ 27.3.1 est fait : **identiques**.
Restent boringssl, WebKit, MobileBackup (§ 3).

## 3. 🔓 Déchiffrement des DMG `.aea` (nouveau, 2026-12-22) — débloque MobileBackup

**Problème précédent :** les binaires `backupd` et `MobileBackup.framework`
sont dans les gros DMG système chiffrés en `.aea` (≈8,6 Go et 2,5 Go ;
l'OTA fait 7,9 Go). La session précédente estimait l'extraction « impossible
ici ».

**Solution :** les `.aea` des IPSW sont chiffrés avec des clés FCS qu'Apple
publie (service `wkms-public.apple.com`, sans authentification) et que
l'outil open source **`ipsw` embarque** (mises à jour automatiques). Aucun
Mac nécessaire. Docs officielles :
<https://blacktop.github.io/ipsw/docs/guides/aea/>

```bash
# 1. Liste des composants du IPSW local
ipsw info <fichier>.ipsw

# 2. Déchiffrement du DMG système contenant /usr/standalone/firmware/
#    (le gros .dmg.aea — celui qui contient le filesystem racine)
ipsw fw aea --output /tmp/dec <chemin>/xxx.dmg.aea

#    Alternative avec extraction directe d'un fichier précis :
ipsw extract --dmg sys <fichier>.ipsw          # monte/extrait le DMG système
ipsw fw aea --key <fichier>.dmg.aea            # ne donne que la clé (outil aea tierce)

# 3. Monter le DMG déchiffré (Linux) et copier les cibles
sudo mount -o loop,ro /tmp/dec/xxx.dmg /mnt/ios
cp /mnt/ios/usr/standalone/firmware/backupd ... 2>/dev/null || true
# backupd : /usr/standalone/firmware/backupd  (ou /System/Library/PrivateFrameworks/MobileBackup.framework)
# MobileBackup.framework : /System/Library/PrivateFrameworks/MobileBackup.framework/...
find /mnt/ios -iname '*MobileBackup*' -o -iname 'backupd*' | head -50
```

Notes :
- Les clés FCS sont **par release** (1 clé iOS par build). Si `ipsw` ne la
  connaît pas encore : `ipsw dl appledb --os iOS --version 27.3 --fcs-keys-json …`
  ou laisser `ipsw fw aea` la récupérer depuis Apple.
- Chaque DMG déchiffré pèse des Go : prévoir l'espace disque, déchiffrer
  **uniquement** les deux DMG nécessaires (27.3 et 27.3.1), pas tout l'IPSW.
- Alternative externe : `@chrispeoples/aea` (Node.js, multiplateforme) si
  `ipsw` échoue sur un format.

**Utilisation ensuite :**

```bash
# extraire les binaires des deux versions puis :
diff -u <(strings backupd-27.3) <(strings backupd-27.3.1) | less
# ou binaires complets :
cmp backupd-27.3 backupd-27.3.1
# recherche des chemins SMS ajoutés (le garde-fou 27.3.1) :
strings backupd-27.3.1 | grep -E 'SMS/(Attachments|Parts|StickerCache|Recents)|MessagesMetaData'
```

## 4. Workflow de test sur appareil (13 Pro, 24C69)

```bash
# 0. Prérequis : iPhone branché en USB, Mode développeur activé,
#    certificat XTL-… accepté (Réglages → Général → VPN et gestion)
xtool-beta devices
# 1. Lancer hotd0g (déjà buildé)
cd research/upstream/hotd0g/poc && xtool-beta dev run --scheme hotd0g
# 2. Sur l'app : Show app identity → Connect to VoiceShortcuts.xpc → Reach app containers
# 3. Copier les logs de l'app dans agents/ ou research/notes/ (jamais de données personnelles)
```

Durée typique : 2–4 min au total (installation 1–2 min, test < 1 min).

**Règles de sécurité device :** sauvegarde (iCloud ou Finder via Windows)
avant tout test à risque ; jamais de suppression de données ; jamais de
mise à jour vers 27.3.1 tant que la piste CVE-2026-145459 est ouverte ;
accord humain avant toute manipulation système.

## 5. Sideloading sans Mac (contexte)

- `xtool-beta dev run` : build + sign + install (ce qu'on utilise).
- SideStore/AltStore sur Linux : possible mais pannes connues (§ 10 de
  `03-pistes.md`) — secondaire.
- **Jamais** de copie de certificat ou de provisionning profile dans le dépôt.
