import "@testing-library/jest-dom";

// jsdom does not implement URL.createObjectURL / revokeObjectURL by default.
if (typeof URL.createObjectURL !== "function") {
  URL.createObjectURL = () => "blob:mock";
}
if (typeof URL.revokeObjectURL !== "function") {
  URL.revokeObjectURL = () => undefined;
}
