# extension.md — PRD & TRD

> **Périmètre de conformité :** ce document spécifie une plateforme de rétro-ingénierie défensive, d'interopérabilité et de réimplémentation *clean-room*. Les demandes de contournement de DRM, génération de clés série ou extraction de secrets sont exclues ; les mécanismes de licence sont isolés et signalés pour remplacement par un modèle d'accès légitime.

---

## 1. PRD — Product Requirements Document

### 1.1 Vision et proposition de valeur
Permettre à un utilisateur d'importer un logiciel déjà compilé (exécutable, installateur, image ISO), de définir une refonte (nouveau nom, identité visuelle, design, fonctionnalités à conserver ou modifier, ou mode *Auto-Décision* borné) et d'obtenir un dépôt source régénéré ainsi que des paquets compilés pour **Windows, macOS, Linux et Android**.

### 1.2 Personas
- **Équipe legacy :** modernise un outil interne sans code source.
- **Ingénieur reverse / sécurité :** cartographie les flux, formats de fichiers et dépendances.
- **Product builder :** applique un rebranding ou délègue des choix UI/UX à l'IA sous contrôle.

### 1.3 Parcours utilisateur (End-to-End)
1. **Import & diagnostic :** dépôt d'un binaire, installateur ou ISO ; vérification de sécurité, détection d'architecture, ressources et modules de licence.
2. **Brief & autonomie :** saisie du nom, de la charte, du périmètre fonctionnel et activation éventuelle du mode *Auto-Décision* (palette, layout, raccourcis).
3. **Validation de la spec :** revue du graphe d'écrans, formats d'E/S et zones ambiguës.
4. **Génération & compilation :** production du code cible, exécution des builds multi-OS et boucle de réparation automatique bornée.
5. **Recette & export :** inspection des captures/émulateurs, ajustements ciblés, téléchargement des paquets et du SBOM.

### 1.4 Exigences fonctionnelles (MoSCoW)
- **Must (P0 — MVP) :** ingestion ISO/PE/ELF/Mach-O, extraction d'assets, analyse statique + sandbox, spécification structurée, rebranding, génération cross-platform, builds Windows/macOS/Linux.
- **Should (P1 — V1) :** adaptation **Android** (UI responsive, permissions, stockage scoped), mode *Auto-Décision* avec score de confiance, auto-réparation de build (max `N` itérations), export SBOM.
- **Could (P2 — V2) :** diff visuel ancien/nouveau flux, plugins formats propriétaires, signature automatisée et publication.
- **Won't (Hors périmètre) :** cracking/keygen, contournement de DRM/TPM/anticheat, garantie 1:1 pour drivers noyau ou systèmes temps réel propriétaires.

### 1.5 KPIs et critères de succès produit
- **Taux de build vert multi-OS** sur un corpus de référence.
- **Score de parité fonctionnelle** (pourcentage de scénarios E2E validés).
- **Délai import → premier build testable.**
- **Taux d'intervention humaine** (corrections manuelles post-génération).

---

## 2. TRD — Technical Requirements Document

### 2.1 Architecture système
1. **Ingestion & sanitization :** montage ISO/UDF, extraction d'installateurs, scan YARA/antivirus, indexation des ressources (icônes, polices, chaînes).
2. **Analyse statique & dynamique :**
   - *Statique :* désassemblage/décompilation assistée, graphe d'appels, imports/exports, détection de packing/obfuscation.
   - *Dynamique :* exécution instrumentée en VM/conteneur éphémère sans accès réseau sortant par défaut (syscalls, E/S, IPC, captures d'états).
3. **Représentation intermédiaire (IR) & décision IA :** consolidation en IR fonctionnelle, résolution des ambiguïtés, moteur *Auto-Décision* contraint par des règles de design system et de sécurité.
4. **Génération de code :**
   - Cœur métier portable (ex. Rust, Go ou C++ selon les besoins natifs).
   - Couche UI découplée : shell desktop/web (ex. Tauri/Web) et adaptation tactile dédiée pour Android.
5. **CI/CD & vérification :** runners isolés par cible, compilation native/croisée, tests unitaires et de non-régression, génération SBOM (CycloneDX/SPDX).

### 2.2 Cibles de compilation et contraintes
| Cible | Formats de sortie | Contraintes techniques clés |
|---|---|---|
| **Windows** | MSI / EXE / portable (`x64`, `ARM64`) | Dépendances MSVC/WebView, chemins AppData/Registry, réputation SmartScreen |
| **macOS** | DMG / PKG / `.app` (`arm64`, Universal) | Sandboxing, entitlements, notarisation |
| **Linux** | AppImage / `.deb` (`x64`, `ARM64`) | Wayland/X11, compatibilité libc/GTK/Qt |
| **Android** | AAB / APK (`arm64-v8a`) | Scoped storage, permissions runtime, ergonomie tactile adaptative |

### 2.3 Fiabilité, sécurité et gouvernance
- **Boucle de réparation bornée :** 3 à 5 itérations maximum erreur-compilateur → patch IA avant escalade humaine.
- **Arrêt propre sur blocage :** rapport partiel explicite si le binaire est chiffré, packé ou anti-analyse.
- **Traçabilité & reproductibilité :** empreintes SHA-256 des entrées/sorties, verrous de dépendances, cache de build indexé par hash d'IR, journal des décisions IA.

### 2.4 Definition of Done (DoD) technique
- Aucun secret ni clé série embarqué dans le dépôt généré.
- Builds reproductibles sur les cibles activées (ou statut d'écart documenté pour Android).
- Rapport de couverture fonctionnelle et SBOM produits à chaque exécution.