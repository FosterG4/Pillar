package Pillar;

# Convenience loader so the module can be syntax-checked and unit-tested from
# the plugin's top-level directory:
#
#     cd cpanel/whm-plugin && perl -c Pillar.pm
#
# The real implementation lives at
# whostmgr/docroot/cgi/addon_pillar/Pillar.pm -- that is the file install.sh
# copies to the server, and it is the single source of truth.  Keeping one copy
# avoids the classic plugin bug where the tested module and the deployed module
# drift apart.

use strict;
use warnings;

use File::Basename ();
use File::Spec ();

BEGIN {
    my $here = File::Basename::dirname( File::Spec->rel2abs(__FILE__) );
    my $real = File::Spec->catfile( $here, qw(whostmgr docroot cgi addon_pillar Pillar.pm) );
    die "Pillar.pm: cannot find $real\n" unless -f $real;
    require $real;
}

1;
