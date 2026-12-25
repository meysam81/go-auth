FNR == NR {
  if ($0 ~ /^[[:space:]]*(#|$)/) next
  floor[$1] = $2 + 0
  order[++nfloor] = $1
  next
}
/^mode:/ { next }
{
  path = $1
  sub(/:[0-9]+\.[0-9]+,[0-9]+\.[0-9]+$/, "", path)
  sub("^" module "/", "", path)
  slash = 0
  for (i = length(path); i > 0; i--) {
    if (substr(path, i, 1) == "/") { slash = i; break }
  }
  pkg = (slash > 0) ? substr(path, 1, slash - 1) : "."
  total[pkg] += $2
  if ($3 > 0) covered[pkg] += $2
  seen[pkg] = 1
}
END {
  fail = 0
  for (i = 1; i <= nfloor; i++) {
    pkg = order[i]
    if (!(pkg in seen)) {
      printf "FAIL  %-18s   ----   recorded in .coverage-floor but absent from the profile: the package was renamed or removed, or its tests stopped being built\n", pkg
      fail = 1
      continue
    }
    pct = (total[pkg] > 0) ? covered[pkg] * 100.0 / total[pkg] : 0.0
    if (pct + 0.05 < floor[pkg]) {
      printf "FAIL  %-18s %6.1f%%  below floor %d%%\n", pkg, pct, floor[pkg]
      fail = 1
    } else {
      printf "ok    %-18s %6.1f%%  floor %d%%\n", pkg, pct, floor[pkg]
    }
  }
  for (pkg in seen) {
    if (!(pkg in floor)) {
      pct = (total[pkg] > 0) ? covered[pkg] * 100.0 / total[pkg] : 0.0
      printf "FAIL  %-18s %6.1f%%  no floor recorded; add it to .coverage-floor\n", pkg, pct
      fail = 1
    }
  }
  exit fail
}
