# UI Design Spec - SOC Scan Tool

## Objectif

Cette spec sert de reference unique pour garder une UI coherente, lisible et
maintenable sur toutes les pages (dashboard, configuration, build, decrypt).

## Tokens

- **Couleurs**: utiliser uniquement les variables CSS (`--c-*`) declarees dans
  `web/templates/base.html`.
- **Typo**:
  - UI: `var(--font-sans)`
  - Donnees techniques: `var(--font-mono)`
- **Rayons**:
  - petit: `--radius-sm`
  - standard: `--radius`
  - cartes: `--radius-lg`
- **Ombres**:
  - discret: `--shadow-sm`
  - elevage hover/panneaux: `--shadow-md`
- **Rythme vertical**:
  - espacement section: `24px`
  - gap de grille: `24px`

## Composants canon

- **Card**
  - structure: `.card` + `.card-header`
  - eviter les styles inline pour bordure/padding
- **Form**
  - `label.form-label` + `input/select/textarea.form-control`
  - hints: `.form-hint`
- **Buttons**
  - primaire: `.btn.btn-primary`
  - secondaire: `.btn.btn-ghost`
  - action critique: `.btn.btn-danger`
- **Table**
  - `table.data-table`
  - wrapper scroll: `.table-scroll` ou `.table-sticky-wrap`
  - premiere colonne sticky uniquement sur tables techniques larges
- **Etat**
  - messages: `.flash-success`, `.flash-danger`, `.flash-info`
  - badge de statut: `badge-green|red|yellow|blue`
- **Log / sortie technique**
  - bloc texte: `.code-box`
  - terminal: `.terminal` + `.terminal-bar`

## Hierarchie visuelle

- Titre de page fort dans la topbar.
- Meta de page discrere via `page_meta`.
- Un seul pattern de section:
  - titre de section
  - contenu
  - actions
- Sur pages denses, utiliser `body_class = page-dense`.

## Dark mode

- Modes supportes: `light`, `dark`, `auto`.
- Persistance: `localStorage` cle `soc_scan_theme`.
- Toujours passer par les tokens; eviter les couleurs hardcodees.
- Si un composant doit rester hardcode, fournir un override explicite pour
  `html[data-theme="dark"]`.

## Accessibilite

- Focus visible obligatoire (`:focus-visible`).
- Cibles cliquables >= 44px pour actions principales.
- Boutons icone-only avec `aria-label`.
- Respecter `prefers-reduced-motion`.

## Micro-interactions

- Transitions courtes (150-250ms), pas d'animations simultanees excessives.
- Feedback immediat:
  - flash serveur
  - toast client (`window.showUiToast`)
- Etats de chargement sur actions longues (build, decrypt, export).

## Do / Don't

- **Do**
  - reutiliser classes utilitaires existantes
  - centraliser les ajustements visuels dans `base.html`
  - garder un espacement coherrent de 24px entre blocs
- **Don't**
  - multiplier les styles inline
  - inventer de nouveaux bleus/verts/rouges hors tokens
  - dupliquer des variantes de composant pour le meme usage

## QA checklist UI (mini)

Utiliser cette checklist avant chaque merge UI:

- **Hierarchie**
  - Le titre de page est visible en moins de 2 secondes.
  - Une seule action principale est dominante par ecran.
  - Les metas sont discretes (`.topbar-meta`, `.form-hint`).
- **Espacements**
  - Les sections majeures respectent 24px.
  - Les colonnes conservent un rythme vertical constant (pas de "trous").
- **Composants**
  - Aucun style inline nouveau dans les templates.
  - Les boutons utilisent uniquement `btn-primary|ghost|danger`.
  - Les tableaux techniques utilisent `table-sticky-wrap` si denses.
- **Dark mode**
  - Verification visuelle en `light`, `dark`, `auto`.
  - Contraste lisible sur badges jaune/bleu et textes secondaires.
- **Accessibilite**
  - Navigation clavier complete (Tab/Shift+Tab/Enter/Espace/Echap si panneau).
  - Focus toujours visible sur tous les controles.
  - Boutons icone-only avec `aria-label`.
- **Feedback**
  - Action longue => spinner ou etat "en cours".
  - Action utilisateur => feedback flash/toast coherent.
