/** Structured error hierarchy distinguishing guest exits, resource limits, and host failures. */

export type ErrorCategory =
  | "invalid_config"
  | "resource_limit"
  | "guest_or_image"
  | "not_found"
  | "conflict"
  | "cancelled"
  | "guest_exit"
  | "host_fault";

export class WasmOSError extends Error {
  readonly category: ErrorCategory;
  readonly code: string;

  constructor(message: string, category: ErrorCategory = "host_fault", code = "internal") {
    super(message);
    this.name = new.target.name;
    this.category = category;
    this.code = code;
  }
}

export class InvalidConfigError extends WasmOSError {
  constructor(message: string, code = "invalid_config") {
    super(message, "invalid_config", code);
  }
}

export class ResourceLimitError extends WasmOSError {
  constructor(message: string, code = "resource_limit") {
    super(message, "resource_limit", code);
  }
}

export class OversubscribedError extends ResourceLimitError {
  constructor(message: string) {
    super(message, "oversubscribed");
  }
}

export class OomKilledError extends ResourceLimitError {
  constructor(message: string) {
    super(message, "oom_killed");
  }
}

export class ImageBootError extends WasmOSError {
  constructor(message: string, code = "image_or_boot") {
    super(message, "guest_or_image", code);
  }
}

export class NotFoundError extends WasmOSError {
  constructor(message: string) {
    super(message, "not_found", "not_found");
  }
}

export class ConflictError extends WasmOSError {
  constructor(message: string) {
    super(message, "conflict", "conflict");
  }
}

export class CancelledError extends WasmOSError {
  constructor(message = "operation cancelled") {
    super(message, "cancelled", "cancelled");
  }
}

export class HostFaultError extends WasmOSError {
  constructor(message: string, code = "host_fault") {
    super(message, "host_fault", code);
  }
}

export class GuestExitError extends WasmOSError {
  readonly exitCode: number;

  constructor(exitCode: number, message: string) {
    super(message, "guest_exit", "non_zero_exit");
    this.exitCode = exitCode;
  }
}

export function errorFromWire(category: string, code: string, message: string): WasmOSError {
  if (code === "oversubscribed") {
    return new OversubscribedError(message);
  }
  if (category === "resource_limit" || code === "out_of_memory" || code === "resource_limit") {
    return new ResourceLimitError(message, code);
  }
  if (category === "invalid_config" || code === "invalid_config") {
    return new InvalidConfigError(message, code);
  }
  if (category === "guest_or_image" || code === "image_or_boot") {
    return new ImageBootError(message, code);
  }
  if (category === "not_found" || code === "not_found") {
    return new NotFoundError(message);
  }
  if (category === "conflict" || code === "conflict") {
    return new ConflictError(message);
  }
  if (category === "cancelled" || code === "cancelled") {
    return new CancelledError(message);
  }
  return new HostFaultError(message, code);
}
