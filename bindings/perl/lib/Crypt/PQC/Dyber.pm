# libpqc-dyber - Post-Quantum Cryptography Library
# Copyright (c) 2024-2026 Dyber, Inc.
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# Perl bindings for libpqc-dyber.

package Crypt::PQC::Dyber;

use strict;
use warnings;
use Carp;

our $VERSION = '1.00';

require XSLoader;
XSLoader::load('Crypt::PQC::Dyber', $VERSION);

# Initialize the library on load
_pqc_init() or croak "Failed to initialize libpqc";

=head1 NAME

Crypt::PQC::Dyber - Post-Quantum Cryptography library bindings

=head1 SYNOPSIS

    use Crypt::PQC::Dyber;

    # KEM
    my $kem = Crypt::PQC::Dyber::KEM->new("ML-KEM-768");
    my ($pk, $sk) = $kem->keygen();
    my ($ct, $ss_enc) = $kem->encaps($pk);
    my $ss_dec = $kem->decaps($ct, $sk);
    # $ss_enc eq $ss_dec

    # Signature
    my $sig = Crypt::PQC::Dyber::Signature->new("ML-DSA-65");
    my ($pk, $sk) = $sig->keygen();
    my $signature = $sig->sign($message, $sk);
    my $valid = $sig->verify($message, $signature, $pk);

    # Stateful signature (LMS, XMSS): $lms_sk is updated in place
    my $lms = Crypt::PQC::Dyber::Signature->new("LMS-SHA256-H10");
    my ($lms_pk, $lms_sk) = $lms->keygen();
    my $lms_sig = $lms->sign_stateful($message, $lms_sk);

=head1 DESCRIPTION

Perl XS bindings for the libpqc-dyber post-quantum cryptography library.

Every failure (an unknown or disabled algorithm, an input of the wrong
length, a non-zero status from the C library) dies with a message; catch
it with C<eval>.

=cut

sub version { _pqc_version() }

sub kem_is_enabled { _pqc_kem_is_enabled($_[0]) ? 1 : 0 }
sub sig_is_enabled { _pqc_sig_is_enabled($_[0]) ? 1 : 0 }
sub status_string  { _pqc_status_string($_[0]) }

sub kem_algorithms {
    my $count = _pqc_kem_algorithm_count();
    return map { _pqc_kem_algorithm_name($_) } 0 .. $count - 1;
}

sub sig_algorithms {
    my $count = _pqc_sig_algorithm_count();
    return map { _pqc_sig_algorithm_name($_) } 0 .. $count - 1;
}

# ------------------------------------------------------------------ #
# KEM class
# ------------------------------------------------------------------ #

package Crypt::PQC::Dyber::KEM;

use strict;
use warnings;
use Carp;

sub new {
    my ($class, $algorithm) = @_;
    my $handle = Crypt::PQC::Dyber::_kem_new($algorithm)
        or croak "Unsupported KEM algorithm: $algorithm";
    return bless { handle => $handle, algorithm => $algorithm }, $class;
}

sub DESTROY {
    my $self = shift;
    Crypt::PQC::Dyber::_kem_free($self->{handle}) if $self->{handle};
}

sub algorithm        { $_[0]->{algorithm} }
sub public_key_size  { Crypt::PQC::Dyber::_kem_public_key_size($_[0]->{handle}) }
sub secret_key_size  { Crypt::PQC::Dyber::_kem_secret_key_size($_[0]->{handle}) }
sub ciphertext_size  { Crypt::PQC::Dyber::_kem_ciphertext_size($_[0]->{handle}) }
sub shared_secret_size { Crypt::PQC::Dyber::_kem_shared_secret_size($_[0]->{handle}) }
sub security_level   { Crypt::PQC::Dyber::_kem_security_level($_[0]->{handle}) }

sub keygen {
    my $self = shift;
    return Crypt::PQC::Dyber::_kem_keygen($self->{handle});
}

sub encaps {
    my ($self, $public_key) = @_;
    return Crypt::PQC::Dyber::_kem_encaps($self->{handle}, $public_key);
}

sub decaps {
    my ($self, $ciphertext, $secret_key) = @_;
    return Crypt::PQC::Dyber::_kem_decaps($self->{handle}, $ciphertext, $secret_key);
}

# ------------------------------------------------------------------ #
# Signature class
# ------------------------------------------------------------------ #

package Crypt::PQC::Dyber::Signature;

use strict;
use warnings;
use Carp;

sub new {
    my ($class, $algorithm) = @_;
    my $handle = Crypt::PQC::Dyber::_sig_new($algorithm)
        or croak "Unsupported signature algorithm: $algorithm";
    return bless { handle => $handle, algorithm => $algorithm }, $class;
}

sub DESTROY {
    my $self = shift;
    Crypt::PQC::Dyber::_sig_free($self->{handle}) if $self->{handle};
}

sub algorithm           { $_[0]->{algorithm} }
sub public_key_size     { Crypt::PQC::Dyber::_sig_public_key_size($_[0]->{handle}) }
sub secret_key_size     { Crypt::PQC::Dyber::_sig_secret_key_size($_[0]->{handle}) }
sub max_signature_size  { Crypt::PQC::Dyber::_sig_max_signature_size($_[0]->{handle}) }
sub is_stateful         { Crypt::PQC::Dyber::_sig_is_stateful($_[0]->{handle}) ? 1 : 0 }

sub keygen {
    my $self = shift;
    return Crypt::PQC::Dyber::_sig_keygen($self->{handle});
}

sub sign {
    my ($self, $message, $secret_key) = @_;
    return Crypt::PQC::Dyber::_sig_sign($self->{handle}, $message, $secret_key);
}

# Stateful schemes (LMS, XMSS) only. Every signature consumes a one-time
# key, so the secret key passed in (which must be a variable) is replaced
# with the advanced key; store it before releasing the signature.
sub sign_stateful {
    my $self = shift;
    # $_[1] aliases the caller's variable, so the XS code can update it.
    return Crypt::PQC::Dyber::_sig_sign_stateful($self->{handle}, $_[0], $_[1]);
}

sub verify {
    my ($self, $message, $signature, $public_key) = @_;
    return Crypt::PQC::Dyber::_sig_verify($self->{handle}, $message, $signature, $public_key);
}

1;

__END__

=head1 LICENSE

Apache-2.0 OR MIT

=head1 COPYRIGHT

Copyright (c) 2024-2026 Dyber, Inc.

=cut
