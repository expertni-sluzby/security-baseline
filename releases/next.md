minor: Nástroj github-hardening pro nastavení GitHubu
Nový nástroj `github-hardening/` (Node.js 20 nebo novější, bez závislostí): skript, který přečte a na žádost správce organizace nastaví nastavení GitHubu kolem kontroly `baseline / gate`. Je to poučení z převzetí CI projektu Adoptium v prosinci 2026: rulesety výchozí větve (jen přes pull request, povinná kontrola, schválení, zákaz force-push a smazání) a tagů vydání, výchozí práva `GITHUB_TOKEN` jen pro čtení, jen povolené akce připnuté na SHA, běhy z forků bez tajných hodnot a skenování tajemství s blokováním pushe.

Režim `--check` jen čte. Změny se provádějí po etapách (`--only`) a jen po potvrzení. Skript nic nemaže a nikdy neoslabí přísnější pravidlo, které už v repozitáři je. Režim `--check-workflows` bez tokenu ověří, že každá akce ve workflowech konzumenta je povolená a připnutá na SHA; patří do CI konzumenta.

Konzument si skript zkopíruje z commitu, který přečetl, a zapíše si commit a sha256 souboru. Skript se nikdy nespouští z `@v1` ani z `main`, protože běží s tokenem správce organizace. Na `baseline.yml` a jeho vstupy se nic nemění. Self-test spouští testy nástroje v novém jobu `github-hardening`.
