rule HackTool_Linux_Over_A_2147983726_0
{
    meta:
        author = "defender2yara"
        detection_name = "HackTool:Linux/Over.A"
        threat_id = "2147983726"
        type = "HackTool"
        platform = "Linux: Linux platform"
        family = "Over"
        severity = "High"
        signature_type = "SIGNATURE_TYPE_ELFHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "handleGatewayStream" ascii //weight: 1
        $x_1_2 = "(*execShell).kill" ascii //weight: 1
        $x_1_3 = "proxy.handleExecClassic" ascii //weight: 1
        $x_1_4 = "github.com/overlan/agent/" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

