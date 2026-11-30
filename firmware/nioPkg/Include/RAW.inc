##
#  Raw blobs copied verbatim into the FD.
#
#  Empty on purpose. caprip ships Binaries/caprip/RawFiles/* (panel xml,
#  uefipil.cfg, charger cfg, battery provisioning); none of those exist for
#  nio, and inventing them would only produce a firmware that claims
#  configuration it does not have.
#
#  Candidates once they are extracted from nio's own firmware:
#    - uefiplat.cfg   (already available: nio-config/uefiplat.cfg)
#    - the panel initialisation sequence for NT36672C
#    - BATTERY.PROVISION / QcomChargerCfg.cfg
#
#  Format when that day comes:
#    FILE FREEFORM = <guid> {
#      SECTION RAW = nioPkg/RawFiles/<file>
#      SECTION UI  = "<name>"
#    }
##
