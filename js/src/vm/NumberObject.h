/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#ifndef vm_NumberObject_h
#define vm_NumberObject_h

#include "Taint.h"

#include "vm/NativeObject.h"

namespace js {

// Foxhound: Number objects can be tainted. A tainted number is represented as
// a NumberObject carrying a TaintFlow in TAINT_SLOT; typeof and friends hide
// the boxing from script (see JS::isTaintedNumber).
class NumberObject : public NativeObject {
  /* Stores this Number object's [[PrimitiveValue]]. */
  static const unsigned PRIMITIVE_VALUE_SLOT = 0;

  /* Foxhound: Stores the Number object's taint information (a heap allocated
   * TaintFlow as PrivateValue, or undefined/nullptr if untainted). */
  static const unsigned TAINT_SLOT = 1;

  static const ClassSpec classSpec_;
  static const JSClassOps classOps_;

 public:
  static const unsigned RESERVED_SLOTS = 2;

  static const JSClass class_;

  /*
   * Creates a new Number object boxing the given number.
   * If proto is nullptr, then Number.prototype will be used instead.
   */
  static inline NumberObject* create(JSContext* cx, double d,
                                     HandleObject proto = nullptr);

  double unbox() const { return getFixedSlot(PRIMITIVE_VALUE_SLOT).toNumber(); }

  static inline NumberObject* createTainted(JSContext* cx, double d,
                                            const TaintFlow& taint,
                                            HandleObject proto = nullptr);

  // Foxhound: frees the TaintFlow. May run off-thread.
  static void finalize(JS::GCContext* gcx, JSObject* obj);

  // Foxhound: called for tainted nursery NumberObjects after a minor GC.
  // Frees the TaintFlow of dead objects and returns nullptr, or returns the
  // (possibly moved) live object.
  static NumberObject* sweepAfterMinorGC(JS::GCContext* gcx,
                                         NumberObject* numobj);

  const TaintFlow& taint() const {
    TaintFlow* flow = getTaintFlow();
    if (flow) {
      return *flow;
    }
    return TaintFlow::getEmptyTaintFlow();
  }

  void setTaint(const TaintFlow& taint);
  void setTaint(const TaintFlow* taint) {
    setTaint(taint ? *taint : TaintFlow::getEmptyTaintFlow());
  }

  bool isTainted() const { return !!getTaintFlow(); }

  TaintFlow* getTaintFlow() const {
    return maybePtrFromReservedSlot<TaintFlow>(TAINT_SLOT);
  }

  void setPrimitiveValue(JS::Value value) {
    setFixedSlot(PRIMITIVE_VALUE_SLOT, value);
  }

 private:
  static JSObject* createPrototype(JSContext* cx, JSProtoKey key);

  inline void setPrimitiveValue(double d) {
    setFixedSlot(PRIMITIVE_VALUE_SLOT, NumberValue(d));
  }
};

}  // namespace js

#endif /* vm_NumberObject_h */
