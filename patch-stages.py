from pathlib import Path
p=Path("idevice/src/remote_pairing/responder.rs")
s=p.read_text()
replacements={
'Waiting for device handshake request':'PAIR_STAGE_HANDSHAKE_WAIT',
'Sending handshake response: {response:#?}':'PAIR_STAGE_HANDSHAKE_REPLY',
'Waiting for pair-setup M1':'PAIR_STAGE_M1_WAIT',
'Sending pair-setup M2 (salt + B)':'PAIR_STAGE_M2_SEND',
'Waiting for pair-setup M3':'PAIR_STAGE_M3_WAIT',
'Sending pair-setup M4 (server proof)':'PAIR_STAGE_M4_SEND',
'Waiting for pair-setup M5 (device identity)':'PAIR_STAGE_M5_WAIT',
'Sending pair-setup M6 (our identity)':'PAIR_STAGE_M6_SEND',
'SRP client proof verification failed (wrong PIN?)':'PAIR_STAGE_PROOF_FAILED',
'Failed to decrypt pair-setup M5: {e:?}':'PAIR_STAGE_IDENTITY_DECRYPT_FAILED',
'Decrypted device identity TLV: {device_tlv:#?}':'PAIR_STAGE_IDENTITY_RECEIVED',
}
for old,new in replacements.items():
    assert old in s, old
    s=s.replace('"'+old+'"','"'+new+'"')
# Use a dedicated tracing target and only enable this target in the file subscriber.
for new in replacements.values():
    s=s.replace('debug!("'+new+'")','debug!(target: "pairing_safe_stage", "'+new+'")').replace('warn!("'+new+'")','warn!(target: "pairing_safe_stage", "'+new+'")')
p.write_text(s)
p=Path("ffi/src/logging.rs")
s=p.read_text(); assert 'EnvFilter::new(file_filter)' in s
p.write_text(s.replace('EnvFilter::new(file_filter)','EnvFilter::new("off,pairing_safe_stage=debug")'))
