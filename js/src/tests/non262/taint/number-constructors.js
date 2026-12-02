// A tainted number passed as a length must behave like the primitive, also
// after the call sites were warmed up with plain arguments.

function newArray(x) { return new Array(x).length; }
function newU8(x) { return new Uint8Array(x).length; }
function newF64(x) { return new Float64Array(x).length; }
function firstU8(x) { return new Uint8Array(x)[0]; }

for (var i = 0; i < 200; i++) {
    assertEq(newArray(3), 3);
    assertEq(newU8(3), 3);
    assertEq(newF64(3), 3);
    assertEq(firstU8([7]), 7);
    assertEq(firstU8({ length: 1, 0: 9 }), 9);
}

function check() {
    var t = taint(3);
    assertEq(newArray(t), 3);
    assertEq(newU8(t), 3);
    assertEq(newF64(t), 3);
    assertEq(new Uint8ClampedArray(t * 4).length, 12);

    assertEq(new Array(taint(2), 5).length, 2);
    assertEq(new Uint8Array([taint(4)])[0], 4);

    assertEq(newU8(new Number(3)), 0);
    assertEq(firstU8(new Number(3)), undefined);
    assertEq(newArray(new Number(3)), 1);
}

runTaintTest(check);

if (typeof reportCompare === "function")
    reportCompare(true, true);
