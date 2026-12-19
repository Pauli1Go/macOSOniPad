/*
 * absentd.c - Minimal clean-exit XPC stand-in for unavailable macOS activation/cryptex daemons
 * (e.g. mobileactivationd, cryptexd). Prevents launchd/mdmclient/loginwindow from hanging
 * indefinitely on EPERM or respawn loops (pattern proven by UniXNU's unixnu-absentd).
 */

#include <dispatch/dispatch.h>
#include <signal.h>
#include <stdlib.h>
#include <unistd.h>
#include <xpc/xpc.h>

int main(int argc, char **argv) {
    (void)argc;
    (void)argv;
    signal(SIGPIPE, SIG_IGN);
    /* Stay resident cleanly without burning CPU so launchd does not respawn-throttle. */
    dispatch_main();
    return 0;
}
