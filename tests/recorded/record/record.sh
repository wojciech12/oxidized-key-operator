#!/usr/bin/env bash
# Records the official operator's output for ../inputs into ../outputs.
# Needs git, Maven and a JDK of 17 or newer. Everything it downloads goes into
# the work directory given as the only argument.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
release=$(cat "$here/../../../hack/upstream-watch/release")
work=${1:?usage: record.sh <work directory>}
mkdir -p "$work"
work=$(cd "$work" && pwd)

if [ ! -d "$work/keycloak" ]; then
	git clone --depth 1 --branch "$release" --filter=blob:none --sparse \
		https://github.com/keycloak/keycloak.git "$work/keycloak"
	git -C "$work/keycloak" sparse-checkout set operator
fi
operator=$work/keycloak/operator

mvn -B -q -f "$operator/pom.xml" -Dmaven.repo.local="$work/m2" \
	dependency:build-classpath -Dmdep.outputFile="$work/classpath.txt"
classpath=$(cat "$work/classpath.txt")

rm -rf "$work/classes"
mkdir -p "$work/classes"
find "$operator/src/main/java" -name '*.java' -print0 |
	while IFS= read -r -d '' file; do printf '"%s"\n' "$file"; done >"$work/sources.txt"
printf '"%s"\n' "$here/Record.java" >>"$work/sources.txt"
# JDK 23 and newer run annotation processors, which generate the builder classes, only when asked.
javac -proc:full -nowarn -d "$work/classes" -cp "$classpath" "@$work/sources.txt"

rm -f "$here"/../outputs/*.yaml
# The official operator copies the proxy variables from its own environment, which ours does not.
env -u HTTP_PROXY -u HTTPS_PROXY -u NO_PROXY \
	java -cp "$work/classes:$classpath" org.keycloak.operator.controllers.Record \
	"$release" "$here/../inputs" "$here/../outputs"
