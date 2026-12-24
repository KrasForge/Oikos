#!/bin/sh
# Takes the garden's site.zip on stdin and puts it live in one step. Called by scripts/publish-garden.sh.
# Every file has to be in SHA256SUMS, and every sum has to match; otherwise the old site stays.
set -eu
cd /site
rm -rf /site/incoming /site/incoming.zip
trap 'rm -rf /site/incoming /site/incoming.zip' EXIT
cat > incoming.zip
mkdir incoming
unzip -q incoming.zip -d incoming
cd incoming
test -f index.html && test -f SHA256SUMS || { echo "this is not a garden: index.html or SHA256SUMS is missing" >&2; exit 1; }
sha256sum -c SHA256SUMS >/dev/null
find . ! -type d ! -path ./SHA256SUMS | sed 's#^\./##' | sort > /tmp/found
sed 's/^[0-9a-f]*  //; s#^\./##' SHA256SUMS | sort > /tmp/listed
cmp -s /tmp/found /tmp/listed || { echo "the files are not the ones that SHA256SUMS lists" >&2; exit 1; }
test -z "$(find . -type l)" || { echo "the site contains links to other files" >&2; exit 1; }
chmod -R a+rX .
digest=$(sha256sum SHA256SUMS | cut -c1-64)
cd ..
old=$(readlink current || true)
if [ "$old" != "site-$digest" ]; then
  rm -rf "site-$digest"
  mv incoming "site-$digest"
  ln -sfn "site-$digest" next
  mv -T next current
fi
for site in site-*; do
  case $site in "site-$digest" | "$old") ;; *) rm -rf "$site" ;; esac
done
echo "live: $digest"
