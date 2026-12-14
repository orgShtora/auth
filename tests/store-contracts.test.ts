import { describe, test } from "bun:test";
import { createMemoryStores } from "./memory-stores.js";
import { registerPersistentStoreContracts } from "./store-contracts.js";

describe("persistent store contracts (memory reference)", () => {
  registerPersistentStoreContracts((name, run) => test(name, run), createMemoryStores(), "memory");
});
