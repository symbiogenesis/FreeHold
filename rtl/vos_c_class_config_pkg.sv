// SPDX-License-Identifier: Apache-2.0
//
// Values required by the profile and absence contract for the imported
// CHERI-CVA6 config_pkg::cva6_user_cfg_t. Keep each audited value literal
// so K-76 can compare it directly to the provenance record.
// [Synthesis provenance](synthesis-provenance.md)
// [Absence register](../docs/hardware/absence-contract.md#3-the-register)
//
// The imported config_pkg.sv declares the record under Solderpad v2.0.
// The repository elects Apache-2.0. [Upstream licenses](../THIRD-PARTY.md)
// Elaboration supplies structural evidence. Core co-simulation compares
// against Sail. Refinement remains open.

package cva6_config_pkg;

  localparam config_pkg::cva6_user_cfg_t cva6_cfg = '{
      XLEN: unsigned'(64),
      VLEN: unsigned'(64),
      FpgaEn: bit'(0),
      FpgaAlteraEn: bit'(0),
      TechnoCut: bit'(0),
      SuperscalarEn: bit'(0),
      ALUBypass: bit'(1),
      NrCommitPorts: unsigned'(1),
      AxiAddrWidth: unsigned'(64),
      AxiDataWidth: unsigned'(64),
      AxiIdWidth: unsigned'(4),
      AxiUserWidth: unsigned'(1),
      MemTidWidth: unsigned'(2),
      NrLoadBufEntries: unsigned'(2),

      // A-15. Disable the scalar FP file, dynamic rounding and extended formats.
      RVF: bit'(0),
      RVD: bit'(0),
      XF16: bit'(0),
      XF16ALT: bit'(0),
      XF8: bit'(0),
      XFVec: bit'(0),

      // A-13. Disable LR/SC and its reservation register.
      RVA: bit'(0),

      RVB: bit'(1),
      ZKN: bit'(0),

      // This scalar-core elaboration omits the separate C-class vector datapath
      // (VLEN=256, R-15-113), the hypervisor and the coprocessor interface.
      RVV: bit'(0),
      RVH: bit'(0),
      CvxifEn: bit'(0),
      CoproType: config_pkg::COPRO_NONE,

      // Disable compressed instructions and their companion extensions.
      RVC: bit'(0),
      RVZCB: bit'(0),
      RVZCMT: bit'(0),
      RVZCMP: bit'(0),

      RVZiCond: bit'(1),

      // Disable cycle and performance counters.
      RVZicntr: bit'(0),
      RVZihpm: bit'(0),
      PerfCounterEn: bit'(0),

      // Select the single purecap mode.
      RVZcheripurecap: bit'(1),
      RVZcherihybrid: bit'(0),

      NrScoreboardEntries: unsigned'(8),

      // A-14. Disable the MMU, walker, all TLBs, and the S/U rings.
      MmuPresent: bit'(0),
      RVS: bit'(0),
      RVU: bit'(0),
      InstrTlbEntries: int'(0),
      DataTlbEntries: int'(0),
      UseSharedTlb: bit'(0),
      SharedTlbDepth: int'(0),

      // The slot-boundary timer is the only asynchronous trap.
      SoftwareInterruptEn: bit'(0),

      HaltAddress: 64'h800,
      ExceptionAddress: 64'h808,

      // A-04 through A-06. Remove all mutable predictor state.
      RASDepth: unsigned'(0),
      BTBEntries: unsigned'(0),
      BPType: config_pkg::BHT,
      BHTEntries: unsigned'(0),
      BHTHist: unsigned'(3),

      DmBaseAddress: 64'h0,
      TvalEn: bit'(1),
      DirectVecOnly: bit'(1),

      // Capabilities replace PMP authority checks.
      NrPMPEntries: unsigned'(0),
      PMPCfgRstVal: {64{64'h0}},
      PMPAddrRstVal: {64{64'h0}},
      PMPEntryReadOnly: 64'd0,
      PMPNapotEn: bit'(0),

      NOCType: config_pkg::NOC_TYPE_AXI4_ATOP,
      NrNonIdempotentRules: unsigned'(2),
      NonIdempotentAddrBase: 1024'({64'h0, 64'h2_0000}),
      NonIdempotentLength: 1024'({64'h1_0000, 64'h8000_0000 - 64'h2_0000}),
      // Only the two main-memory windows in [the SoC map](vos_soc_map_pkg.sv)
      // are executable. The lower ROM and device regions are data only.
      NrExecuteRegionRules: unsigned'(2),
      ExecuteRegionAddrBase: 1024'({64'h1_0000_0000, 64'h8000_0000}),
      ExecuteRegionLength: 1024'({64'h2_0000_0000, 64'h8000_0000}),
      NrCachedRegionRules: unsigned'(2),
      CachedRegionAddrBase: 1024'({64'h8000_0000, 64'h1_0000}),
      CachedRegionLength: 1024'({64'h40000000, 64'h1_0000}),
      MaxOutstandingStores: unsigned'(7),

      // Omit debug and trigger modules in every lifecycle state.
      DebugEn: bit'(0),
      SDTRIG: bit'(0),
      Mcontrol6: bit'(0),
      Icount: bit'(0),
      Etrigger: bit'(0),
      Itrigger: bit'(0),

      AxiBurstWriteEn: bit'(1),

      // A-09 and A-10. Every configuration elaborates the caches.
      // Keep upstream sizes until the authored SRAM replacement lands.
      IcacheByteSize: unsigned'(16384),
      IcacheSetAssoc: unsigned'(4),
      IcacheLineWidth: unsigned'(128),
      DCacheType: config_pkg::WT,
      DcacheByteSize: unsigned'(32768),
      DcacheSetAssoc: unsigned'(8),
      DcacheLineWidth: unsigned'(256),
      DcacheFlushOnFence: 1'b1,
      DcacheInvalidateOnFlush: 1'b0,

      DataUserEn: unsigned'(1),
      WtDcacheWbufDepth: int'(8),
      FetchUserWidth: unsigned'(64),
      FetchUserEn: unsigned'(0),
      NrLoadPipeRegs: int'(1),
      NrStorePipeRegs: int'(0),
      DcacheIdWidth: int'(1),

      // A-16. Bind one tag plane explicitly.
      CheriCapTagWidth: int'(1),

      RVFI_DII: int'(0)
  };

  // The imported tree reads these names directly. Derive the first three
  // from the record. The tracer sits outside the record and stays disabled.
  localparam CVA6ConfigXlen = cva6_cfg.XLEN;
  localparam CVA6ConfigDataUserWidth = cva6_cfg.CheriCapTagWidth;
  localparam CVA6ConfigRVZcheripurecap = cva6_cfg.RVZcheripurecap;
  localparam CVA6ConfigRvfiTrace = 0;

endpackage
