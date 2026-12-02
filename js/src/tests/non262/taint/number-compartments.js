// Tainted numbers must stay numbers when they cross a compartment boundary or
// go through a structured clone.

function sourceOf(n) {
    var flow = n.taint.flow;
    return flow[flow.length - 1].operation;
}

function checkCompartments() {
    var g = newGlobal({ newCompartment: true });

    g.x = taint(5);
    assertEq(g.eval("typeof x"), "number");
    assertEq(g.eval("x === 5"), true);
    assertEq(g.eval("x.taint.flow.length > 0"), true);

    var back = g.eval("taint(7)");
    assertEq(typeof back, "number");
    assertEq(back === 7, true);
    assertEq(Object.getPrototypeOf(back), Number.prototype);
    assertNumberTainted(back);

    g.inc = function (v) { return v + 1; };
    var r = g.eval("inc(taint(1))");
    assertEq(typeof r, "number");
    assertEq(r === 2, true);
    assertNumberTainted(r);

    var obj = g.eval("({ n: taint(9), a: [taint(3)] })");
    assertEq(typeof obj.n, "number");
    assertEq(obj.n === 9, true);
    assertEq(typeof obj.a[0], "number");
    assertNumberTainted(obj.n);
}

function checkStructuredClone() {
    function rt(v, scope) {
        return deserialize(serialize(v, undefined, scope ? { scope } : undefined));
    }

    var n = rt(taint(5));
    assertEq(typeof n, "number");
    assertEq(n === 5, true);
    assertEq(sourceOf(n), "manual taint source");

    var o = rt({ a: taint(1.5), b: [taint(2), 3] });
    assertEq(typeof o.a, "number");
    assertEq(o.a === 1.5, true);
    assertNumberTainted(o.a);
    assertNumberTainted(o.b[0]);
    assertEq(o.b[1], 3);

    var t = taint(4);
    var arr = rt([t, t]);
    assertEq(arr[0] === 4 && arr[1] === 4, true);
    assertNumberTainted(arr[1]);

    var d = rt(taint(7), "DifferentProcess");
    assertEq(typeof d, "number");
    assertNumberTainted(d);

    var plain = rt(new Number(6));
    assertEq(typeof plain, "object");
    assertEq(plain instanceof Number, true);
}

runTaintTest(checkCompartments);
runTaintTest(checkStructuredClone);

if (typeof reportCompare === "function")
    reportCompare(true, true);
