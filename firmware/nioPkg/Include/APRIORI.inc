##
#  Dispatch order overrides for the nio FV.
#
#  caprip lists prebuilt vendor DXE here (Binaries/<device>/QcomPkg/Drivers/...);
#  nio has no such binary set - its ABL carries a single monolithic MbmPkg
#  application and no DXE volume at all (nio-dump/ABL-FINDINGS.md).
#
#  R39: DarwinBoot must dispatch before NioBoot. NioBoot's UefiMain never
#  returns (it runs the UniXNU menu for the whole session), so anything the
#  dispatcher reaches after NioBoot never runs at all: for R12-R38 DarwinBoot
#  sat behind NioBoot in the FV and the menu's "xnu" entry died in
#  LocateProtocol with EFI_NOT_FOUND ("'iPadOS 17.7.11 kernel' returned: Not
#  Found") before DarwinBoot was ever started. Moving the INF line in nio.fdf
#  was NOT enough -- GenFv kept writing NioBoot first, so the ordering is
#  pinned here with an APRIORI DXE entry, which the DXE core honours
#  explicitly ahead of its FV walk. NioBoot then reads the loader protocol
#  itself as a belt-and-suspenders check (NioEnsureXnuLoader in NioBoot.c).
#
#  When another driver needs to run before another one (SimpleFbDxe before
#  GraphicsConsoleDxe, for instance), add the INF line here, not in DXE.inc -
#  DXE.inc is generated and would lose the edit.
##

APRIORI DXE {
  INF  DarwinBootPkg/Driver/DarwinBoot.inf
}
