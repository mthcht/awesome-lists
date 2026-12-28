rule Trojan_Win64_C2Agent_P_2147985452_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/C2Agent.P!MTB"
        threat_id = "2147985452"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "C2Agent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "BeaconData" ascii //weight: 1
        $x_1_2 = "BeaconOutput" ascii //weight: 1
        $x_1_3 = "BeaconPrintf" ascii //weight: 1
        $x_1_4 = "agent.self_delete" ascii //weight: 1
        $x_1_5 = "crates/agent-modules/src/bof/cs_shim.rs" ascii //weight: 1
        $x_1_6 = "crates/agent-modules/src/bof/loader/coff.rs" ascii //weight: 1
        $x_1_7 = "crates/agent-modules/src/persist/win_com_dll.rs" ascii //weight: 1
        $x_1_8 = "crates/agent-modules/src/stealth/inject_engine.rs" ascii //weight: 1
        $x_1_9 = "crates/agent-modules/src/stealth/sleep_encrypt.rs" ascii //weight: 1
        $x_1_10 = "steal_token" ascii //weight: 1
        $x_1_11 = "hide_install" ascii //weight: 1
        $x_1_12 = "shellcode_b64" ascii //weight: 1
        $x_1_13 = "spawninject_agent" ascii //weight: 1
        $x_1_14 = "uac_bypass" ascii //weight: 1
        $x_1_15 = "{\"c2_host\":\"" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

