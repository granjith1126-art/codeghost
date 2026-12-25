"""Fetch everything a Maven project needs, without letting the project take part.

Maven's own `dependency:go-offline` misses packages: a plugin's extra dependencies, a newer version the project asks for, and
modules that depend on each other. So Maven first writes down the complete project ("effective POM"), and one small made-up
module per plugin and per project module then asks for exactly what is written there. Only two plugins run while the registry can be
reached: Maven's own `help` and `dependency`. The project's plugins are downloaded here and start later, in the closed container.
"""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from typing import Dict, List, Optional, Sequence, Set, Tuple
from xml.sax.saxutils import escape

_SETUP = """cat > /tmp/settings.xml <<X
<settings><mirrors><mirror><id>central</id><mirrorOf>*</mirrorOf><url>$1/</url></mirror></mirrors></settings>
X
M="mvn -B -ntp -s /tmp/settings.xml -Dmaven.repo.local=/deps/m2 -Dmaven.artifact.threads=16 -Daether.connector.basic.threads=16"
M="$M -Daether.dependencyCollector.impl=bf -Daether.dependencyCollector.bf.threads=16 -Daether.metadataResolver.threads=16"
"""
MARK = "=== plugin"
READ = _SETUP + """$M org.apache.maven.plugins:maven-help-plugin:3.5.1:effective-pom -Doutput=/tmp/effective.xml >&2 || exit 1
cat /tmp/effective.xml"""
# The plugins that Maven adds by itself to a packaging it learns from an extension have no version there: it looks for the newest one.
FETCH = _SETUP + """if [ "$2" = newest ]; then
  mkdir -p /tmp/newest && cd /tmp/newest
  for p in resources compiler surefire jar; do $M org.apache.maven.plugins:maven-$p-plugin:help >&2 & done
  wait
  for p in install deploy; do                                      # these never start, but Maven wants to know their version
    at=org/apache/maven/plugins/maven-$p-plugin; mkdir -p /deps/m2/$at && cd /deps/m2/$at
    curl -fsS --retry 2 -o maven-metadata-central.xml "$1/$at/maven-metadata.xml"
    v=$(grep -o '<version>3[0-9.]*<' maven-metadata-central.xml | tail -1 | tr -cd '0-9.')
    mkdir -p "$v" && curl -fsS --retry 2 -o "$v/maven-$p-plugin-$v.pom" "$1/$at/$v/maven-$p-plugin-$v.pom"
  done
  cd /work
fi
M="$M -T 6 -q org.apache.maven.plugins:maven-dependency-plugin:3.8.1:resolve"
$M --fail-at-end >&2; code=$?
(cd maybe && $M --fail-never >/dev/null 2>&1)
# Maven may choose another version of a package when it starts the plugin itself, so fetch every version that was considered.
cd /deps/m2 && find . -name '*.pom' | sed 's|^\\./||; s|\\.pom$||' | while read -r f; do
  kind=$(sed -n 's|.*<packaging> *\\([a-z0-9-]*\\) *</packaging>.*|\\1|p' "$f.pom" | head -1)
  case "$kind" in pom) ;; signature) [ -f "$f.$kind" ] || echo "$f.$kind" ;; *) [ -f "$f.jar" ] || echo "$f.jar" ;; esac
done | xargs -r -P 12 -I{} curl -fsS --retry 2 -o {} "$1/{}" 2>/dev/null
# "Any version from 1.81 up to 1.82" is answered from the registry's list of versions, so that list has to be here too.
find . -name '*.pom' -exec awk '{ v = $0; sub(/^[^>]*>/, "", v); sub(/<.*/, "", v) } /<groupId>/ { g = v } /<artifactId>/ { a = v }
  /<version> *[[(]/ && (g a) ~ /^[A-Za-z0-9._-]+$/ { p = g; gsub(/[.]/, "/", p); print p "/" a }' {} + | sort -u | while read -r at; do
  [ -f "$at/maven-metadata-central.xml" ] || { mkdir -p "$at"; echo "$at"; }
done | xargs -r -P 12 -I{} curl -fsS --retry 2 -o {}/maven-metadata-central.xml "$1/{}/maven-metadata.xml" 2>/dev/null
find /deps/m2 -name '*.jar' | sed 's|.*/||' | sort -u
grep -rlE '<packaging> *maven-plugin' --include='*.pom' . | xargs -r grep -l '<optional>true' | while read -r f; do echo; echo "%s"; cat "$f"; done
exit $code""" % MARK
_PROVIDERS = ("surefire-junit4", "surefire-junit47", "surefire-junit-platform", "surefire-testng", "surefire-junit3")
# A repository folder that Maven may write to, made of links to the read-only one. Without the notes on where a file came from, Maven
# takes each package as installed here.
LOCAL = "cp -rs /deps/m2 /tmp/m2 && find /tmp/m2 '(' -name _remote.repositories -o -name resolver-status.properties ')' -delete; "
# Style, licence and release checks are not tests, and several of them want the internet. The build goes on without them.
NO_CHECKS = [f"-D{name}=true" for name in ("checkstyle.skip", "animal.sniffer.skip", "rat.skip", "enforcer.skip", "spotbugs.skip", "pmd.skip", "cpd.skip", "license.skip",
                                           "spotless.check.skip", "spotless.apply.skip", "japicmp.skip", "forbiddenapis.skip", "spring-javaformat.skip", "gpg.skip")]
_SAFE = re.compile(r"^[\w.+-]+$")
Key = Tuple[str, str]


def _key(e: ET.Element) -> Key:
    return (e.findtext("groupId") or "org.apache.maven.plugins").strip(), (e.findtext("artifactId") or "").strip()


def _dependency(e: ET.Element, managed: bool = False) -> Optional[str]:
    """One <dependency>, written again from its checked fields; None when it is not a downloadable package."""
    fields = {t: (e.findtext(t) or "").strip() for t in ("version", "type", "classifier", "scope", "optional")}
    group, name = _key(e)
    if fields["scope"] == "system" or not all(_SAFE.match(v) for v in (group, name)) or not fields["version"]:
        return None
    if not managed:
        fields["scope"] = ""                                       # a test package is needed as much as any other
    fields["optional"] = ""
    skip = "".join(f"<exclusion><groupId>{escape((x.findtext('groupId') or '*').strip())}</groupId><artifactId>{escape((x.findtext('artifactId') or '*').strip())}"
                   "</artifactId></exclusion>" for x in e.iterfind("exclusions/exclusion"))
    return (f"<dependency><groupId>{group}</groupId><artifactId>{name}</artifactId>" + "".join(f"<{t}>{escape(v)}</{t}>" for t, v in fields.items() if v)
            + (f"<exclusions>{skip}</exclusions>" if skip else "") + "</dependency>")


def _simple(group: str, name: str, version: str, more: str = "") -> str:
    return f"<dependency><groupId>{group}</groupId><artifactId>{name}</artifactId><version>{version}</version>{more}</dependency>"


def projects_in(effective: str) -> List[ET.Element]:
    """The projects of an effective POM, without namespaces. Raises ET.ParseError when it is not one."""
    if "<!DOCTYPE" in effective:
        raise ET.ParseError("a document type is not part of a POM")
    start = effective.find("<?xml")
    root = ET.fromstring(effective[max(start, 0):].encode())
    for e in root.iter():
        if isinstance(e.tag, str):
            e.tag = e.tag.rpartition("}")[2]
    return [root] if root.tag == "project" else root.findall("project")


def optional_packages(printed: str) -> List[str]:
    """What the plugins call optional. A project that uses a plugin does not get it, but Maven does when it starts the plugin."""
    found: List[str] = []
    for text in printed.split(MARK)[1:]:
        try:
            pom = projects_in(text)[0]
        except (ET.ParseError, IndexError):
            continue
        known = {"${project.version}": (pom.findtext("version") or pom.findtext("parent/version") or "").strip()}
        for d in pom.iterfind("dependencies/dependency"):
            version = (d.findtext("version") or "").strip()
            coordinates = (*_key(d), known.get(version, version))
            needed = (d.findtext("optional") or "").strip() == "true" and (d.findtext("scope") or "compile").strip() in ("compile", "runtime")
            if needed and all(map(_SAFE.match, coordinates)):
                found.append(":".join(coordinates))
    return sorted(set(found))


def questions(projects: Sequence[ET.Element], extensions: Sequence[str], newest_surefire: Sequence[str] = ()) -> Dict[str, bytes]:
    """The made-up modules: file name -> POM. `extensions` are group:name:version."""
    own: Dict[Key, ET.Element] = {_key(p): p for p in projects}
    asks: List[Tuple[str, str]] = []                                # (dependency management, dependencies)
    maybe: List[Tuple[str, str]] = []                               # asked for as well, and nothing fails without them
    surefire: Set[str] = set(newest_surefire)

    def _launchers(project: ET.Element) -> Set[str]:
        """Surefire adds the launcher that fits the project's JUnit: 5.11.4 belongs to platform 1.11.4; since 6 the numbers are the same."""
        found = set()
        for d in project.iter("dependency"):
            group, version = _key(d)[0], (d.findtext("version") or "").strip()
            if group == "org.junit.platform" and _SAFE.match(version):
                found.add(version)
            elif group == "org.junit.jupiter" and _SAFE.match(version):
                found.add(re.sub(r"^5\.", "1.", version))
        return found

    def outside(project: ET.Element, seen: Set[Key]) -> List[str]:
        found: List[str] = []
        for d in project.iterfind("dependencies/dependency"):
            if _key(d) not in own:
                found.append(_dependency(d) or "")
            elif _key(d) not in seen:                               # another module of the project: what it needs, instead of it
                seen.add(_key(d))
                found += outside(own[_key(d)], seen)
        return found

    for project in projects:
        managed = "".join(_dependency(d, True) or "" for d in project.iterfind("dependencyManagement/dependencies/dependency") if _key(d) not in own)
        asks.append((managed, "".join(dict.fromkeys(outside(project, {_key(project)})))))
        maybe += [("", _simple("org.junit.platform", "junit-platform-launcher", v)) for v in sorted(_launchers(project))]
        for plugin in project.iterfind("build/plugins/plugin"):
            group, name = _key(plugin)
            version = (plugin.findtext("version") or "").strip()
            if (group, name) in own or not all(_SAFE.match(v) for v in (group, name, version)):
                continue
            extra = [d for d in plugin.iterfind("dependencies/dependency") if _key(d) not in own]
            asks.append((_simple(group, name, version, "<type>pom</type><scope>import</scope>"), _simple(group, name, version) + "".join(_dependency(d) or "" for d in extra)))
            if name == "maven-surefire-plugin":
                surefire.add(version)
            # Packages that only a plugin's settings name: annotation processors, signatures of older Java versions.
            maybe += [("", _dependency(e) or "") for c in plugin.iter("configuration") for e in c.iter() if e.find("artifactId") is not None and _key(e) not in own]
    asks += [("", _simple(*e.split(":"))) for e in extensions]

    # Surefire chooses the package for the project's test framework only when the tests run. No version of it has all of them.
    maybe += [("", _simple("org.apache.maven.surefire", p, v)) for v in sorted(surefire) for p in _PROVIDERS]
    return {**_modules([a for a in dict.fromkeys(asks) if a[1]], ""), **_modules([a for a in dict.fromkeys(maybe) if a[1]], "maybe/")}


def _modules(asks: Sequence[Tuple[str, str]], folder: str) -> Dict[str, bytes]:
    head = "<project><modelVersion>4.0.0</modelVersion><groupId>codeghost.ask</groupId><version>1</version>"
    files = {f"{folder}m{i}/pom.xml": f"{head}<artifactId>m{i}</artifactId><dependencyManagement><dependencies>{m}</dependencies></dependencyManagement>"
                              f"<dependencies>{d}</dependencies></project>".encode() for i, (m, d) in enumerate(asks)}
    modules = "".join(f"<module>m{i}</module>" for i in range(len(asks)))
    files[f"{folder}pom.xml"] = f"{head}<artifactId>all</artifactId><packaging>pom</packaging><modules>{modules}</modules></project>".encode()
    return files
