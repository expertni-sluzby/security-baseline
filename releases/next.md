minor: Kontrola závislostí vidí i knihovny služeb, které berou verze z rodičovského pom.xml
Nástroj osv-scanner přeskakoval bez hlášení každý `pom.xml`, který u žádné závislosti neuvádí verzi, protože je všechny přebírá z rodiče nebo z BOM. To je obvyklá podoba služby na Spring Boot. Kontrola u ní nehlásila nic a prošla, i když služba obsahovala knihovnu se známou zranitelností. Novější vydání nástroje (do 2.8.1) chybu mají také.

Job `dependencies` teď právě takové soubory prohledá druhým průchodem i s nepřímými závislostmi. Nespouští Maven ani nic z repozitáře. V repozitáři bez takového `pom.xml` se druhý průchod nespustí. Jinde prodlouží job podle počtu souborů, nejvýš o deset minut; co se do té doby stihne, platí.

Soubor nebo přímá závislost, u kterých nástroj kontrolu nedokončil, jsou nově vidět: jako varování u souboru, v souhrnu běhu s důvodem a jako varování kontroly `gate`. Platí to i pro první průchod, kde selhání dosud zakryl jiný nález. Když registr nezná jen některou přímou závislost, například ze soukromého registru, kontrola ji jmenuje a zbytek souboru prověří. Bez hlášení zůstává jen to, co nehlásí sám osv-scanner, například nepřímá závislost, kterou bez chyby přeskočí; seznam je v docs/baseline.md, oddíl „Maven versions from a parent“. Výjimka s důvodem patří do nového souboru `.osv-maven-ignore` v kořeni repozitáře; výjimka bez vyjmenovaných knihoven zakryje i výpadek registru.

Dokud něco zůstává nezkontrolované a bez výjimky, nahrání do DefectDojo nálezy nástroje osv-scanner jen přidává a žádný nezavírá. Job `upload to DefectDojo` na to upozorní při každém běhu.

Nový vstup `maven-managed` má výchozí hodnotu `report`: nic, co druhý průchod najde nebo nestihne, neblokuje. Nálezy jsou v anotacích, v souhrnu běhu a v DefectDojo. Zranitelnost, kterou najde i první průchod, blokuje jako dosud. S `maven-managed: enforce` a `enforce: true` blokují i nálezy druhého průchodu a soubory, které se nepodařilo celé zkontrolovat. Výchozí hodnotou se `enforce` stane v pozdějším vydání, které to oznámí předem.

Zranitelnost, která se má vynechat jen u jednoho projektu, patří do `osv-scanner.toml` vedle jeho `pom.xml`; jinde v repozitáři se hlásí dál. Funguje to jen v repozitáři, který nemá `osv-scanner.toml` v kořeni, protože ten nahrazuje všechny ostatní.
