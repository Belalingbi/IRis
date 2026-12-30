# extension.md — TDR & PRD (IA de Rétro-Ingénierie & Réimplémentation Multi-Cibles)

> **Note de cadrage juridique & technique**
> - Ce document définit un système de **rétro-ingénierie défensive / interopérabilité / réimplémentation « clean room »**.
> - Le contournement de protections de licence (DRM, clés série, activations) est **hors périmètre** pour la distribution ou l'usage non autorisé ; le système doit détecter et signaler les mécanismes de licence comme des contraintes fonctionnelles à remplacer (ex. authentification propre ou licence open/commerciale du nouvel éditeur), jamais les contourner.
> - La recompilation « 1:1 exacte » d'un binaire arbitraire vers 4 OS est techniquement asymptotique : la cible produit une **réimplémentation équivalente** (fonctionnalités, UX/UI, formats supportés) et un **rapport de couverture/écarts**.

---

## Partie 1 — TDR (Termes de Référence)

### 1.1 Contexte et objectifs
Concevoir et spécifier une plateforme d'IA capable d'ingérer un artefact logiciel existant (exécutable compilé, archive d'installation, image disque/ISO), d'en extraire la structure et le comportement observable, d'appliquer des directives de rebranding/évolution (ou des choix autonomes bornés), puis de générer et compiler une nouvelle version multi-plateforme : **Windows, macOS, Linux et Android**.

### 1.2 Périmètre technique
- **Entrées acceptées (en bac à sable isolé / air-gapped) :**
  - Exécutables et bibliothèques (PE/EXE/DLL, Mach-O, ELF, APK/AAB selon cas).
  - Installateurs et images disques (MSI, PKG, AppImage, ISO/UDF).
  - Directives utilisateur (nom, identité visuelle, thème, fonctionnalités à garder/retirer, mode « autonomie IA »).
- **Sorties attendues :**
  - Code source régénéré + projet reproductible.
  - Artefacts compilés : Windows (x64/ARM64), macOS (Universal/arm64), Linux (x64/ARM64, AppImage/deb), Android (AAB/APK arm64-v8a).
  - Rapport d'audit : fonctionnalités reconstruites, dépendances tierces, alertes licences/sécurité, tests de non-régression.

### 1.3 Contraintes et exigences non fonctionnelles
- **Sécurité & isolation :** exécution dynamique uniquement dans des VM/conteneurs éphémères sans accès réseau sortant par défaut ; scan antivirus/YARA avant analyse.
- **Traçabilité :** journalisation des étapes d'extraction, prompts, décisions autonomes de l'IA et hashes SHA-256 des entrées/sorties.
- **Maintenabilité :** privilégier une architecture modulaire (UI découplée du cœur métier) pour faciliter le portage Android (où un portage UI desktop direct est rarement pertinent).
- **Conformité :** blocage ou marquage explicite des demandes visant l'extraction de secrets, malwares ou contournement illégal de DRM.

### 1.4 Livrables attendus
1. Moteur d'ingestion & extraction (ISO, installateurs, métadonnées, assets).
2. Pipeline d'analyse statique & dynamique (désassemblage, graphe d'appels, capture E/S).
3. Orchestrateur IA de spécification & génération de code (avec garde-fous).
4. Chaîne de compilation CI/CD multi-OS (Windows, macOS, Linux, Android).
5. Suite de tests automatisés (unitaires, UI/screenshot diff, scénarios).

---

## Partie 2 — PRD (Product Requirements Document)

### 2.1 Personas
- **Mainteneur / Éditeur legacy :** possède les binaires d'un ancien logiciel interne sans sources et veut le porter sur OS modernes.
- **Architecte / Développeur reverse :** veut accélérer l'audit, la documentation et le prototypage d'une alternative compatible.
- **Product Builder (mode guidé/autonome) :** veut un rebranding complet et des choix UX délégués à l'IA, avec validation humaine.

### 2.2 Parcours utilisateur (User Journeys)
1. **Import & Vérification :** l'utilisateur dépose un `.exe` ou `.iso` ; le système vérifie le format, la sécurité et affiche un résumé (architecture, dépendances, ressources, présence éventuelle d'un module de licence).
2. **Brief de transformation :** l'utilisateur saisit le nouveau nom, la charte, les modules à conserver/modifier et active (ou non) le mode *Auto-Décision* (couleurs, layout, raccourcis, architecture).
3. **Extraction & Cartographie :** l'IA produit un graphe de fonctionnalités (écrans, workflows, formats de fichiers, APIs) et demande validation des zones ambiguës.
4. **Génération & Compilation :** l'orchestrateur génère le code cible, lance les builds Windows/macOS/Linux/Android et produit les logs d'erreurs/corrections automatiques (boucle de réparation bornée).
5. **Recette & Export :** l'utilisateur inspecte les captures/émulateurs, ajuste via prompts ciblés, puis télécharge les paquets et le SBOM.

### 2.3 Exigences fonctionnelles (Priorisées)
- **P0 (MVP)**
  - Ingestion ISO/EXE/ELF/Mach-O + extraction d'icônes/strings/ressources.
  - Analyse statique de base + bac à sable d'observation comportementale.
  - Génération d'une spécification fonctionnelle structurée (JSON/Markdown).
  - Rebranding (nom, palette, logo généré/importé) et génération d'application cross-platform (ex. Rust/Tauri ou Flutter/WebView pour desktop + adaptation mobile).
  - Build automatisé Windows, macOS, Linux.
- **P1 (V1)**
  - Support complet **Android** (adaptation layout responsive, permissions, stockage scoped).
  - Mode *Auto-Décision IA* avec scoring de confiance et justification.
  - Boucle d'auto-réparation de compilation (max N itérations) + tests de régression.
  - Export SBOM (CycloneDX/SPDX) et rapport de parité fonctionnelle.
- **P2 (V2)**
  - Éditeur visuel de différences (ancien flux vs nouveau flux).
  - Plugins communautaires pour formats propriétaires / protocoles industriels.
  - Signature de code automatisée et publication sur canaux de distribution.

### 2.4 Métriques de succès (KPIs)
- **Taux de build vert multi-OS** (sur un corpus de référence de logiciels simples/moyens).
- **Score de parité fonctionnelle** (% de cas de test E2E validés).
- **Temps moyen de cycle** (import → premier build testable).
- **Taux d'intervention humaine** (nombre de corrections manuelles nécessaires après génération).

### 2.5 Risques et mitigations
| Risque | Impact | Mitigation |
|---|---|---|
| Binaire obfusqué / packé / chiffré | Élevé | Détection précoce, arrêt propre avec rapport partiel, pas de promesse de décompilation. |
| Divergences UI/UX sur Android | Élevé | Séparer cœur métier et couche UI ; proposer un mode *Adaptive Mobile* plutôt qu'un clone pixel. |
| Hallucinations de code / régressions | Élevé | Compilation stricte, tests automatisés, revue diff, garde-fous sur les E/S fichiers. |
| Dépendances natives absentes | Moyen | Mapping vers bibliothèques standards cross-platform + fallback explicite. |

### 2.6 Hors périmètre explicite
- Cracking, génération de keygens, contournement de DRM/TPM/anticheat.
- Garantie de compatibilité binaire 1:1 pour drivers noyau (KMDF/KEXT) ou logiciels temps réel propriétaires.