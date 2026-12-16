#!/usr/bin/env perl
use strict;
use warnings;

sub rewrite {
    my ($line) = @_;
    $line =~ s/\bCHECK(?!_)\(\s*(.+?)\s*(==|!=|>=|<=)\s*(.+?)\s*\);/
        my %m = (q(==)=>q(CHECK_EQ), q(!=)=>q(CHECK_NE), q(>=)=>q(CHECK_GE), q(<=)=>q(CHECK_LE));
        "$m{$2}($1, $3);"/gex;
    $line =~ s/\bCHECK(?!_)\(\s*(\S.*?)\s+([<>])\s+(\S.*?)\s*\);/
        my %m = (q(<)=>q(CHECK_LT), q(>)=>q(CHECK_GT));
        "$m{$2}($1, $3);"/gex;
    return $line;
}

my @cases = (
    # [input, expected]
    ["CHECK(a == b);",                           "CHECK_EQ(a, b);"],
    ["CHECK(a != b);",                           "CHECK_NE(a, b);"],
    ["CHECK(a >= b);",                           "CHECK_GE(a, b);"],
    ["CHECK(a <= b);",                           "CHECK_LE(a, b);"],
    ["CHECK(a > b);",                            "CHECK_GT(a, b);"],
    ["CHECK(a < b);",                            "CHECK_LT(a, b);"],
    ["CHECK(km_pos < brace_pos);",               "CHECK_LT(km_pos, brace_pos);"],
    ["CHECK(m->send_count > 0);",                "CHECK_GT(m->send_count, 0);"],
    # must NOT be rewritten
    ["CHECK(static_cast<bool>(rg));",            "CHECK(static_cast<bool>(rg));"],
    ["CHECK(m->field.is_state(S::A));",          "CHECK(m->field.is_state(S::A));"],
    ["CHECK(s.contains(\"<table\"));",           "CHECK(s.contains(\"<table\"));"],
    ["CHECK(fn(x, static_cast<uint16_t>(n)));",  "CHECK(fn(x, static_cast<uint16_t>(n)));"],
);

my $fail = 0;
for my $c (@cases) {
    my ($in, $exp) = @$c;
    my $out = rewrite($in);
    if ($out ne $exp) {
        print "FAIL  in:   [$in]\n      got:  [$out]\n      want: [$exp]\n";
        $fail = 1;
    }
}

exit $fail;
