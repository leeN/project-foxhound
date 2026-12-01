// Tainted numbers are NumberObjects. Each tier (interpreter, Baseline ICs, Ion)
// must treat them like the primitive number they stand for. The call sites
// below are warmed up with plain numbers first, so stubs and Ion code that
// were specialized for primitives later see tainted numbers.

function typeofOf(x) { return typeof x; }
function typeofIsNumber(x) { return typeof x === "number"; }
function strictEq(x, y) { return x === y; }
function looseEq(x, y) { return x == y; }
function truthy(x) { return x ? "y" : "n"; }
function not(x) { return !x; }
function sw(x) {
    switch (x) {
      case 4: return "four";
      case 5: return "five";
      default: return "other";
    }
}
function mapGet(m, x) { return m.get(x); }
function setHas(s, x) { return s.has(x); }
function concat(x) { return "n=" + x; }
function charCode(s) { return s.charCodeAt(1); }
function toNumber(s) { return Number(s); }
function lookup(tbl, k) { return tbl[k]; }
function isNumberInstance(x) { return x instanceof Number; }
function fixed(x) { return x.toFixed(1); }

function checkPlain() {
    assertEq(typeofOf(5), "number");
    assertEq(typeofIsNumber(5), true);
    assertEq(strictEq(5, 5), true);
    assertEq(looseEq(5, 5), true);
    assertEq(truthy(0), "n");
    assertEq(not(0), true);
    assertEq(sw(5), "five");
    assertEq(mapGet(new Map([[5, "v"]]), 5), "v");
    assertEq(setHas(new Set([5]), 5), true);
    assertEq(concat(5), "n=5");
    assertEq(charCode("abc"), 98);
    assertEq(toNumber("42"), 42);
    assertEq(lookup({ A: 1 }, "A"), 1);
    assertEq(isNumberInstance(new Number(5)), true);
    assertEq(fixed(5), "5.0");
}

function checkTainted() {
    var five = taint(5), zero = taint(0), nan = taint(NaN);

    assertEq(typeofOf(five), "number");
    assertEq(typeofIsNumber(five), true);
    assertEq(typeofIsNumber(new Number(5)), false);

    assertEq(strictEq(five, 5), true);
    assertEq(strictEq(5, five), true);
    assertEq(strictEq(five, taint(5)), true);
    assertEq(strictEq(five, 6), false);
    assertEq(strictEq(five, {}), false);
    assertEq(looseEq(five, taint(5)), true);
    assertEq(looseEq(five, "5"), true);

    assertEq(truthy(zero), "n");
    assertEq(truthy(nan), "n");
    assertEq(truthy(five), "y");
    assertEq(truthy(new Number(0)), "y");
    assertEq(not(zero), true);
    assertEq(not(five), false);

    assertEq(sw(five), "five");
    assertEq(sw(taint(4.5)), "other");

    assertEq(mapGet(new Map([[5, "v"]]), five), "v");
    assertEq(setHas(new Set([5]), five), true);

    assertTainted(concat(five));
    assertNumberTainted(charCode(taint("abc")));
    assertNumberTainted(toNumber(taint("42")));
    assertNumberTainted(lookup({ A: 1 }, taint("A")));

    assertEq(isNumberInstance(five), false);
    assertEq(isNumberInstance(new Number(5)), true);
    assertEq(fixed(five), "5.0");
    assertTainted(fixed(five));
    assertTainted(five.toExponential(2));
    assertTainted(five.toPrecision(3));
    assertTainted(five.toLocaleString());
}

for (var i = 0; i < 200; i++) {
    checkPlain();
}
runTaintTest(checkTainted);

if (typeof reportCompare === "function")
    reportCompare(true, true);
