minor: Zrcadlo Maven Central pro osv-scanner
Nový volitelný vstup `maven-registry`: adresa zrcadla Maven Central, ze kterého osv-scanner čte soubory `pom.xml` rodičů a závislostí. Self-hosted runnery mají jednu společnou adresu a Maven Central jí při větším provozu odpovídá 429. Job `dependencies` pak spadl a zablokoval pull request, i když v něm nic špatně nebylo.

Výchozí hodnota je prázdná a pro konzumenty, kteří vstup nenastaví, se nic nemění. Když zadané zrcadlo neodpovídá, čte se z Maven Central jako dosud. Zranitelnosti se dál berou z osv.dev, zrcadlo na nálezy nemá vliv.
