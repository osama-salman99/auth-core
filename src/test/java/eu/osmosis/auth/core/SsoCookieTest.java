package eu.osmosis.auth.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.util.HexFormat;
import org.junit.jupiter.api.Test;

class SsoCookieTest {

    // Pinned interop vector: the same (key, user, exp) mints this exact string in the login service, so
    // tests that mint cookies here make the ones osmosis-auth makes. Do not update it to make a failure go away.
    private static final String KEY = "testkey123";
    private static final String USER = "owner";
    private static final long EXP = 9999999999L;
    private static final String REF =
            "b3duZXI6OTk5OTk5OTk5OTphMTdlOTZhZDBlZjg0YTcyYTUxZjQxZWY4ODI5MzY5M2EyMDhkOTI1ZWQzMTg0M2JiYzkzZTNkOGY1Y2NjNGM5";

    // The guest-account contract's vectors, shared with the login service and the other copies in the same way.
    private static final String CKEY = "test-signing-key-0123456789";
    private static final long CEXP = 4102444800L;
    private static final String K2_HEX = "3fa94106fbb9c67e7a02634c8c6cffc406a5341e2fb710f24facf8e2c8d4a53c";
    private static final String V1_OWNER =
            "b3duZXI6NDEwMjQ0NDgwMDo0N2RlODcxNDA1MmFlN2VmMzgxMWQ1M2YwMWQ1ZmRmMWMyNGE1ZDc0MThjZjBmYmEzYWFjMTMyNjg5NjFjNzNh";
    private static final String V2_ALICE =
            "YWxpY2U6NDEwMjQ0NDgwMDoyOGY1NWQxMWYwODFlNmIzMGMzM2M1YzUwNDZlMjQ3NmRhNmE2MGQ3MGMyMTY5NjEwNzljYzgwOTU2MTc2NjU1";
    private static final String V1_ON_ALICE =
            "YWxpY2U6NDEwMjQ0NDgwMDo1Zjk1MTU2YTY1YzEzNGZhNTUyMjdiZDk3NzUwMmIxZmM4MjljNTkyNDQ4YjhiNzJkMWM1MGZhMTQ3ODMyMjFm";
    private static final String V2_ON_OWNER =
            "b3duZXI6NDEwMjQ0NDgwMDowNzY0NzgwODRmMjdiM2IzZjE1MmM2YmVmZDM3ZTUwNWE0NWYzMmE5NDdhMGQ2NDFjYjY3Y2ZkMjFhYzhiZDI3";
    private static final long BEFORE = 1_800_000_000L;

    @Test
    void mintMatchesTheCrossLanguageVector() {
        assertEquals(REF, SsoCookie.mint(KEY, USER, EXP));
    }

    @Test
    void theContractVectorsAreMintedExactly() {
        assertEquals(K2_HEX, HexFormat.of().formatHex(SsoCookie.v2Key(CKEY)));
        assertEquals(V1_OWNER, SsoCookie.mint(CKEY, "owner", CEXP));
        assertEquals(V2_ALICE, SsoCookie.mintV2(CKEY, "alice", CEXP));
        assertEquals(V1_ON_ALICE, SsoCookie.mint(CKEY, "alice", CEXP));
        assertEquals(V2_ON_OWNER, SsoCookie.mintV2(CKEY, "owner", CEXP));
        // ...and match the tests' own, independent recipe.
        assertEquals(V1_OWNER, TestCookies.v1(CKEY, "owner", CEXP));
        assertEquals(V2_ALICE, TestCookies.v2(CKEY, "alice", CEXP));
    }

    @Test
    void aClaimIsTheNameAndExpiryWithoutTheSignature() {
        assertEquals(new SsoCookie.Claim("owner", CEXP), SsoCookie.claim(V1_OWNER, BEFORE));
        assertEquals(new SsoCookie.Claim("alice", CEXP), SsoCookie.claim(V2_ALICE, BEFORE));
        // a forged signature still parses: only osmosis-auth can tell, which is why the filter always asks it
        assertEquals(new SsoCookie.Claim("alice", CEXP), SsoCookie.claim(SsoCookie.mintV2("other-key", "alice", CEXP), BEFORE));
    }

    @Test
    void expiredEmptyAndGarbageClaimNothing() {
        assertNull(SsoCookie.claim(V1_OWNER, CEXP), "now == exp");
        assertNull(SsoCookie.claim(V2_ALICE, CEXP + 1), "after exp");
        assertNull(SsoCookie.claim("not-base64!!", BEFORE));
        assertNull(SsoCookie.claim("", BEFORE));
        assertNull(SsoCookie.claim(null, BEFORE));
        assertNull(SsoCookie.claim(SsoCookie.mintV2(CKEY, "", CEXP), BEFORE), "no name");
    }

    @Test
    void aNameWithAColonSplitsOnTheLastTwo() {
        assertEquals(new SsoCookie.Claim("a:b", CEXP), SsoCookie.claim(SsoCookie.mintV2(CKEY, "a:b", CEXP), BEFORE));
    }
}
