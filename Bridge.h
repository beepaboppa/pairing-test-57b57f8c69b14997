#include <stdint.h>
typedef struct PairableHostCancel PairableHostCancel;
typedef struct RpPairingFileHandle RpPairingFileHandle;
typedef struct RpPairingPeerDeviceC RpPairingPeerDeviceC;
typedef struct { int32_t code; int32_t sub_code; const char *message; } IdeviceFfiError;
PairableHostCancel *pairable_host_cancel_new(void);
void pairable_host_cancel_signal(const PairableHostCancel *);
void pairable_host_cancel_free(PairableHostCancel *);
IdeviceFfiError *pairable_host_accept(const char *, const char *, uint16_t, void (*)(const char *, void *), void *, const PairableHostCancel *, uint8_t *, RpPairingPeerDeviceC **, RpPairingFileHandle **);
IdeviceFfiError *rp_pairing_file_write(RpPairingFileHandle *, const char *);
IdeviceFfiError *rp_pairing_file_read(const char *, RpPairingFileHandle **);
void rp_pairing_file_free(RpPairingFileHandle *);
void idevice_error_free(IdeviceFfiError *);

int32_t idevice_init_logger(int32_t, int32_t, char *);
