rule Pillar_Mock_Feed_Marker
{
    meta:
        description = "Mock YARAify rule: matches the Pillar integration marker string"
        author = "pillar-integration-tests"
        reference = "https://example.invalid/pillar-integration"
        tlp = "TLP:WHITE"
    strings:
        $marker = "PILLAR-MOCK-FEED-MARKER" ascii
    condition:
        $marker
}
