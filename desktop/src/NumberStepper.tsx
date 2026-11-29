import { useRef, type InputHTMLAttributes, type MouseEvent } from "react";

import { Icon } from "./Icon";

type NumberStepperProps = Omit<InputHTMLAttributes<HTMLInputElement>, "type" | "min" | "max"> & {
  min: number;
  max: number;
};

/**
 * Native `<input type="number">` with themed −/+ buttons in place of the
 * WebKitGTK spin buttons. The input stays the only focusable, labelled
 * control: arrow keys and typing work as before, so the buttons are
 * pointer-only helpers hidden from assistive technology.
 */
export function NumberStepper({ min, max, value, disabled, ...inputProps }: NumberStepperProps) {
  const inputRef = useRef<HTMLInputElement>(null);
  const current = Number(value);
  const known = value !== "" && value !== undefined && Number.isFinite(current);

  const step = (direction: 1 | -1) => (event: MouseEvent<HTMLButtonElement>) => {
    event.preventDefault();
    const input = inputRef.current;
    if (!input || input.disabled) return;
    if (direction > 0) input.stepUp();
    else input.stepDown();
    // Keep focus in the field so blur-committed drafts still save on blur.
    input.focus();
    input.dispatchEvent(new Event("input", { bubbles: true }));
  };

  return <span className="number-stepper">
    <input ref={inputRef} {...inputProps} type="number" min={min} max={max} value={value} disabled={disabled} />
    <button className="number-stepper-button" type="button" tabIndex={-1} aria-hidden="true" disabled={disabled || (known && current <= min)} onMouseDown={(event) => event.preventDefault()} onClick={step(-1)}><Icon name="minus" /></button>
    <button className="number-stepper-button" type="button" tabIndex={-1} aria-hidden="true" disabled={disabled || (known && current >= max)} onMouseDown={(event) => event.preventDefault()} onClick={step(1)}><Icon name="plus" /></button>
  </span>;
}
