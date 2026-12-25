#!/usr/bin/env bash
# The safety audit and the harnesses must not fail because grep -q stopped reading early.
#
# grep -q exits at its first match. When its input comes through a pipe whose
# writer is still sending, that writer dies of SIGPIPE, and under pipefail the
# check fails although the text it looks for is there. On a loaded CI runner
# this failed the audit at random (#411). This replays that failure with a body
# big enough to make it certain, checks the audit's way of matching survives
# it, and keeps every script here free of checks that read a pipe with grep -q.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
AUDIT="$ROOT/Scripts/audit_firewall_safety.sh"

fail() {
  echo "AUDIT PIPE SAFETY TEST FAILED: $*" >&2
  exit 1
}

# The audit's own helper, taken from the script so this tests what it runs.
helper="$(awk '/^read_all_then\(\) \{$/ {a=1} a {print} a && /^\}$/ {exit}' "$AUDIT")"
[ -n "$helper" ] || fail "the audit no longer defines read_all_then"
eval "$helper"

# Several megabytes with the needle on the first line: grep finds it in its
# first read and quits while the writer still has almost everything left.
body="needle"$'\n'"$(awk 'BEGIN { for (i = 0; i < 200000; i++) print "filler line " i " of a long Swift function body" }')"

# The old form: this is the failure the audit hit, made certain by the size.
# The reader sits in an array so the search below does not report this line.
stops_early=(grep -Fq 'needle')
if (printf '%s\n' "$body" | "${stops_early[@]}") 2>/dev/null; then
  fail "the replay did not reproduce the broken pipe, so it proves nothing"
fi

# Matching captured text with a here-string reads nothing through a pipe.
grep -Fq 'needle' <<<"$body" || fail "a here-string match missed text that is there"

# Readers that must read a pipe get it drained first, so the writer finishes.
printf '%s\n' "$body" | read_all_then grep -Fq 'needle' \
  || fail "read_all_then grep missed text that is there, or its writer died of a broken pipe"
printf '%s\n' "$body" | read_all_then grep -Eq '^filler line 199999 ' \
  || fail "read_all_then grep missed a match on the last line"
if printf '%s\n' "$body" | read_all_then grep -Fq 'not in the body'; then
  fail "read_all_then grep matched text that is not there"
fi
printf '%s\n' "$body" | read_all_then grep -Fvq 'needle' \
  || fail "read_all_then grep -v did not see the lines without the text"
printf '%s\n' "$body" | read_all_then rg -q 'needle' \
  || fail "read_all_then rg missed text that is there, or its writer died of a broken pipe"
printf '%s\n' "$body" | read_all_then awk '/needle/ { found = 1; exit } END { exit !found }' \
  || fail "an awk program that exits early still breaks its writer's pipe"

# Empty input stays empty: no made-up empty line for -v to find, and rg reads
# the empty pipe instead of searching the current directory.
if printf '' | read_all_then grep -vq 'anything'; then
  fail "read_all_then turned empty input into a line"
fi
if (cd "$ROOT" && printf '' | read_all_then rg -q 'read_all_then'); then
  fail "read_all_then made rg search the current directory on empty input"
fi

# No script that sets pipefail may read a pipe with a reader that can stop early
# (grep -q, grep -m, rg -q, head, sed with q, an awk program that exits before
# END), unless read_all_then drains the pipe for it. Outside grep -q, whose exit
# status is the whole answer, a result kept with || true is fine too. A pipeline
# split over several lines counts as one. Other harnesses had the same random
# failure as the audit (#884). Use a here-string (grep -q x <<<"$text"),
# sed -n 1p instead of head -1, or read_all_then.
early_readers() {
  perl -ne '
    # Hides |, &, ; and ) inside quotes, where they are part of an awk program
    # or a pattern and not the end of the command. A "$(...)" is shell again.
    sub hide_quoted {
      my ($text) = @_;
      my $out = "";
      my @in = ("shell");
      my $hide = sub { (my $part = shift) =~ tr/|&;)/,/; $out .= $part };
      while (1) {
        my $quoted = $in[-1] eq "quotes";
        if (!$quoted && $text =~ /\G(\x27[^\x27]*\x27)/gc) { $hide->($1) }
        elsif ($text =~ /\G(\\.)/gc) { $hide->($1) }
        elsif ($text =~ /\G"/gc) {
          if ($quoted) { pop @in } else { push @in, "quotes" }
          $out .= "\"";
        }
        elsif ($text =~ /\G(\$\()/gc || (!$quoted && $text =~ /\G(\()/gc)) {
          push @in, "shell";
          $out .= $1;
        }
        elsif (!$quoted && $text =~ /\G\)/gc) {
          pop @in if @in > 1;
          $out .= ")";
        }
        elsif ($text =~ /\G(.)/gcs) { if ($quoted) { $hide->($1) } else { $out .= $1 } }
        else { return $out }
      }
    }
    sub check {
      my $line = $text; $text = "";
      return if $line =~ /^\s*#/;
      my $shown = $line;
      # The command the app installs runs under plain sh, without pipefail; the
      # scripts only quote it.
      $line =~ s{/usr/bin/readlink /usr/local/bin/\w+ [|] /usr/bin/grep -qxF}{}g;
      $line =~ s/END\s*\{[^}]*\}//g;
      # As written too, which finds a pipeline inside quotes, as in bash -c.
      print "$ARGV:$start: $shown\n" if reads_early($line) || reads_early(hide_quoted($line));
    }
    sub reads_early {
      my ($line) = @_;
      my $pipe = qr/(?:^|[^|])\|&?\s*(?:[({]\s*)*(?:\w+=\S*\s+|command\s+)*(?:\/\S*\/)?/;
      my $grep = qr/$pipe(?:[efz]?grep|rg)\b[^|&;)]*?\s/;
      my $status = $line =~ /$grep-[A-Za-z0-9]*q/ || $line =~ /$grep--(?:quiet|silent)/;
      my $output = $line =~ /$grep(?:-[A-Za-z0-9]*m|--max-count)/
        || $line =~ /${pipe}head\b/
        || $line =~ /${pipe}sed\b[^|]*[0-9\/;,{ ]q\b/
        || $line =~ /${pipe}awk\b[^|]*\bexit\b/;
      return $status || ($output && $line !~ /\|\|\s*true/);
    }
    chomp;
    check() if $text ne "" && !$more && !/^\s*\|(?!\|)/;
    $start = $. if $text eq "";
    $text .= $_;
    # An awk program goes on until its single quote closes.
    my $awk = $text =~ /.*[^|]\|&?\s*(?:[({]\s*)*awk\b(.*)/ ? $1 : "";
    $more = $text !~ /^\s*#/ && ($text =~ s/\\$/ / || $text =~ /(?:^|[^|])\|&?\s*[({]?\s*$/
      || ($awk =~ tr/\x27//) % 2);
    if (eof) { check() if $text ne ""; $more = 0; close ARGV }
  ' "$@"
}

# The search has to find the forms it forbids and leave the safe ones alone.
# PIPE stands for | so that these samples are not findings themselves.
samples="$(mktemp -d)"
trap 'rm -rf "$samples"' EXIT
expect_found() {  # expect_found <yes|no> <shell text>
  local found=no
  printf '%s\n' "${2//PIPE/|}" >"$samples/sample.sh"
  [ -z "$(early_readers "$samples/sample.sh")" ] || found=yes
  [ "$found" = "$1" ] || fail "the search for early readers should say $1 to: $2"
}
expect_found yes 'printf "%s\n" "$body" PIPE grep -q needle'
expect_found yes 'if awk 1 "$f" PIPE grep -A1 -Fq needle; then'
expect_found yes 'awk 1 "$f" PIPE /usr/bin/grep --quiet needle'
expect_found yes 'awk 1 "$f" PIPE grep -q needle PIPEPIPE true'
expect_found yes $'awk 1 "$f" \\\n  PIPE grep -q needle'
expect_found yes $'awk 1 "$f" PIPE\n  grep -q needle'
expect_found yes $'awk 1 "$f"   \\\n  && awk 2 "$f" \\\n  PIPE grep -q needle'
expect_found yes 'line="$(grep -n needle "$f" PIPE head -1)"'
expect_found yes 'awk 1 "$f" PIPE sed 1q'
expect_found yes 'awk 1 "$f" PIPE awk "/needle/ { print; exit }"'
expect_found yes $'awk 1 "$f" PIPE awk \'\n  /needle/ { print; exit }\n\''
expect_found yes 'awk 1 "$f" PIPE grep -e needle -q'
expect_found yes 'awk 1 "$f" PIPE grep -A 3 -q needle'
expect_found yes 'awk 1 "$f" PIPE grep needle -q'
# A | inside an awk program or a pattern does not end the command (#887).
expect_found yes $'awk 1 "$f" PIPE awk \'/(case PIPE})/ {exit} {print}\''
expect_found yes $'awk 1 "$f" PIPE awk \'a PIPEPIPE b {exit} {print}\''
expect_found yes $'awk 1 "$f" PIPE awk \'\n  a PIPEPIPE /b PIPE c/ { print; exit }\n\''
expect_found yes $'body="$(awk 1 "$f" PIPE awk \'/(a PIPE b)/ {exit} {print}\')"'
expect_found yes 'awk 1 "$f" PIPE awk "/a PIPE b/ {exit} {print}"'
expect_found yes $'awk 1 "$f" PIPE grep -E \'aPIPEb\' -q'
expect_found yes 'awk 1 "$f" PIPE grep -E "(a;b)&" -q'
expect_found yes 'awk 1 "$f" PIPE { grep -q needle; }'
expect_found yes 'awk 1 "$f" PIPE (grep -q needle)'
expect_found yes $'awk 1 "$f" PIPE {\n  grep -q needle\n}'
expect_found yes $'bash -c \'awk 1 "$f" PIPE grep -q needle\''
expect_found no $'awk 1 "$f" PIPE awk \'/a PIPE b/ { n++ } END { exit !(n PIPEPIPE m) }\''
expect_found no $'awk 1 "$f" PIPE awk \'/a PIPE b/ {print}\' PIPEPIPE exit 1'
expect_found no $'awk 1 "$f" PIPE read_all_then awk \'/(case PIPE})/ {exit} {print}\''
expect_found no $'awk 1 "$f" PIPE grep -E \'aPIPEb\' >"$out"; grep -q other "$out"'
expect_found no 'grep -q needle <<<"$body"'
expect_found no 'awk 1 "$f" PIPE grep needle >"$out" && grep -q other "$out"'
expect_found no $'awk 1 "$f" PIPE awk \'\n  /needle/ { found = 1 }\n  END { exit !found }\n\''
expect_found no 'grep -q needle "$f" PIPEPIPE grep -q other "$f"'
expect_found no 'awk 1 "$f" PIPE read_all_then grep -q needle'
expect_found no 'line="$(grep -n needle "$f" PIPE head -1 PIPEPIPE true)"'
expect_found no 'awk 1 "$f" PIPE awk "/needle/ { found = 1 } END { exit !found }"'
expect_found no 'line="$(grep -n needle "$f" PIPE sed -n 1p)"'
expect_found no '# awk 1 "$f" PIPE grep -q needle'

scripts=()
while IFS= read -r script; do scripts+=("$script"); done < <(grep -l pipefail "$ROOT"/Scripts/*.sh)
[ "${#scripts[@]}" -gt 100 ] || fail "found only ${#scripts[@]} scripts with pipefail to search"
offenders="$(early_readers "${scripts[@]}")"
if [ -n "$offenders" ]; then
  printf '%s\n' "$offenders" >&2
  fail "these checks can fail at random when a reader stops early; use a here-string, sed -n 1p or read_all_then"
fi

echo "Audit pipe safety test passed (${#scripts[@]} scripts searched)."
