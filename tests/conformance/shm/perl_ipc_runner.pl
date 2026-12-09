#!/usr/bin/perl
# Runs one Perl test file of System V IPC (arch-plan.md M6-10) and passes only when every test
# ran and passed: a `not ok`, a skipped test or a skipped file (`1..0`) fails it, so a missing
# system call cannot pass as "skipped because the kernel has no SysV IPC".
#
# usage: perl_ipc_runner.pl <directory to run in> <test file relative to it>
use strict;
use warnings;

my ($dir, $test) = @ARGV;
die "usage: $0 <dir> <test.t>\n" unless defined $test;
chdir $dir or die "chdir $dir: $!\n";

my $pid = open(my $out, '-|') // die "fork: $!\n";
if ($pid == 0) {
    open(STDERR, '>&', \*STDOUT) or die "dup: $!\n";
    exec($^X, $test) or die "exec $test: $!\n";
}
my ($plan, $ok, @bad) = (undef, 0);
while (my $line = <$out>) {
    print $line;
    if ($line =~ /^1\.\.(\d+)/) {
        $plan = $1;
        push @bad, "skipped: $line" if $1 == 0;
    } elsif ($line =~ /^not ok/ && $line !~ /#\s*TODO/i) {
        push @bad, $line;
    } elsif ($line =~ /^ok\b.*#\s*skip/i) {
        push @bad, "skipped: $line";
    } elsif ($line =~ /^ok\b/) {
        $ok++;
    }
}
close $out;
my $status = $? >> 8;
push @bad, "exit status $status\n" if $?;
push @bad, "no plan\n" unless defined $plan;
push @bad, "ran $ok of $plan\n" if defined $plan && $ok != $plan;
if (@bad) {
    print STDERR "FAIL $test: $_" for @bad;
    exit 1;
}
print "PASS $test: $ok tests\n";
exit 0;
