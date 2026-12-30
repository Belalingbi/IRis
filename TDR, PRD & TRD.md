# extension.md — TDR, PRD & TRD (IA de Rétro-Ingénierie & Réimplémentation Multi-Cibles)

> **Cadre de conformité et limites**
> - Plateforme orientée **rétro-ingénierie défensive, interopérabilité, migration legacy et réimplémentation clean-room**.
> - Aucun contournement de DRM, génération de clé/keygen ou extraction de secrets : les vérifications de licence sont signalées et isolées pour remplacement par un modèle d'accès légitime.
> - Résultat visé : **équivalence fonctionnelle et UX** (avec rebranding ou décisions autonomes encadrées), pas une copie binaire identique.

---

## 1. TDR — Termes de Référence

### 1.1 Objectif
Spécifier une IA capable d'ingérer un logiciel déjà compilé (exécutable, installateur, image ISO), d'en extraire la structure et les comportements observables, d'appliquer des consignes de refonte (nom, design, branding, ou mode *Auto-Décision* borné), puis de générer et compiler des paquets pour **Windows, macOS, Linux et Android**.

### 1.2 Périmètre d'entrée et de sortie
- **Entrées :** PE/EXE/DLL, Mach-O, ELF, MSI/PKG/AppImage, ISO/UDF, brief utilisateur (rebranding, périmètre, niveau d'autonomie).
- **Sorties :**
  - Dépôt source régénéré et reproductible.
  - Binaires/paquets : Windows (x64/ARM64), macOS (arm64/Universal), Linux (x64/ARM64, AppImage/deb), Android (AAB/APK arm64-v8a).
  - Rapport d'audit : couverture fonctionnelle, écarts, dépendances, SBOM, alertes sécurité/licence.

### 1.3 Exigences transverses
- **Isolation :** analyse dynamique exclusivement dans des VM/conteneurs éphémères sans accès réseau sortant par défaut.
- **Traçabilité :** journalisation des étapes, prompts, décisions autonomes de l'IA et empreintes SHA-256.
- **Découplage :** séparation stricte entre cœur métier et interface pour permettre une adaptation Android crédible.

### 1.4 Livrables
1. Module d'ingestion et d'extraction d'artefacts.
2. Moteur d'analyse statique et dynamique.
3. Orchestrateur de spécification, rebranding et génération de code.
4. Chaîne CI/CD multi-OS + suite de tests automatisés.

---

## 2. PRD — Product Requirements Document

### 2.1 Personas
- **Éditeur / Équipe legacy :** modernise un outil interne sans code source.
- **Ingénieur reverse / Sécurité :** cartographie des flux, formats et dépendances.
- **Product Builder :** demande un rebranding rapide ou délègue des choix UI/UX à l'IA sous contrôle.

### 2.2 Parcours utilisateur
1. **Import & diagnostic :** dépôt d'un `.exe`, `.iso` ou archive ; contrôle de sécurité, détection d'architecture, ressources et modules de licence.
2. **Brief & autonomie :** définition du nouveau nom, charte graphique, fonctionnalités à garder/retirer et activation du mode *Auto-Décision* (palette, layout, raccourcis).
3. **Spécification interactive :** revue du graphe d'écrans, formats de fichiers et workflows ambigus.
4. **Génération & compilation :** production du code, builds multi-OS, boucle de réparation automatique bornée.
5. **Validation & export :** inspection des captures/émulateurs, retouches ciblées, téléchargement des paquets + SBOM.

### 2.3 Priorisation
- **P0 (MVP) :** extraction ISO/binaires, analyse statique + bac à sable, spécification JSON/Markdown, rebranding, génération cross-platform, builds Windows/macOS/Linux.
- **P1 (V1) :** adaptation **Android** (UI responsive, permissions, stockage scoped), mode *Auto-Décision* avec score de confiance, auto-réparation de build (max `N` itérations), export SBOM.
- **P2 (V2) :** diff visuel ancien/nouveau flux, plugins formats propriétaires, signature automatisée et publication.

### 2.4 KPIs & Garde-fous
- **KPIs :** taux de build vert multi-OS, score de parité fonctionnelle (tests E2E), délai import → build testable, taux d'intervention humaine.
- **Hors périmètre :** cracking/contournement DRM, compatibilité binaire 1:1 pour drivers noyau ou systèmes temps réel propriétaires.

---

## 3. TRD — Technical Requirements Document

### 3.1 Architecture logique
1. **Couche Ingestion & Sanitization :** montage ISO/UDF, extraction d'installateurs, scan YARA/antivirus, catalogage des assets (icônes, polices, chaînes, schémas).
2. **Couche Reverse & Observation :**
   - *Statique :* désassemblage/décompilation assistée, graphe d'appels, imports/exports, détection de packing/obfuscation.
   - *Dynamique :* exécution instrumentée en sandbox (appels système, E/S fichiers, IPC, captures d'écran d'états UI).
3. **Couche Synthèse & Décision IA :** consolidation en IR (*Intermediate Representation* fonctionnelle), résolution des ambiguïtés, moteur de *Auto-Décision* contraint par des règles de design system et de sécurité.
4. **Couche Génération de Code :**
   - Cœur métier portable (ex. Rust ou Go/C++ selon besoins natifs).
   - Couche UI découplée : desktop/web shell (ex. Tauri/Web) et adaptation mobile dédiée pour Android.
5. **Couche Build & Vérification :** runners CI/CD isolés par cible, compilation croisée/native, tests unitaires, tests de non-régression, génération SBOM (CycloneDX/SPDX).

### 3.2 Spécifications techniques par cible
| Cible | Formats de sortie | Contraintes clés |
|---|---|---|
| **Windows** | MSI / EXE / portable (x64, ARM64) | Dépendances MSVC/WebView, chemins Registry/AppData, SmartScreen |
| **macOS** | DMG / PKG / `.app` (arm64, Universal) | Sandboxing, notarisation, entitlements |
| **Linux** | AppImage / `.deb` (x64, ARM64) | Wayland/X11, dépendances libc/GTK/Qt |
| **Android** | AAB / APK (`arm64-v8a`) | Scoped storage, permissions runtime, ergonomie tactile (pas de clone pixel desktop) |

### 3.3 Exigences de sécurité, fiabilité et performance
- **Boucle de réparation bornée :** maximum 3 à 5 cycles automatiques erreur-compilateur → patch IA avant escalade humaine.
- **Détection de blocage :** arrêt propre avec rapport partiel si le binaire est chiffré, packé ou anti-analyse.
- **Reproductibilité :** verrous de dépendances, caches de build par hash d'IR, conservation des journaux d'exécution.
- **Critères d'acceptation techniques (DoD) :**
  - 0 secret/clé série embarqué dans le dépôt généré.
  - Builds reproductibles sur les 4 cibles (ou statut explicite d'écart pour Android).
  - Rapport de couverture fonctionnelle généré à chaque run.