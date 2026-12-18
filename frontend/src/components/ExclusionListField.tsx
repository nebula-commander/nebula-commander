import React, { useState } from "react";
import { Button, Label, TextInput } from "flowbite-react";
import { HiTrash } from "react-icons/hi";
import { MAX_EXCLUSIONS } from "../utils/exclusions";


interface Preset {
  label: string;
  entries: string[];
}

interface Props {
  id: string;
  label: string;
  help: string;
  values: string[];
  editing: boolean;
  placeholder: string;
  onChange: (values: string[]) => void;
  /** Shape check before an entry is added; the backend validates fully on save. */
  validate: (entry: string) => string | null;
  presets?: Preset[];
}

/** Add-one / delete-each list of node exclusions (lighthouse.local_allow_list /
 * remote_allow_list), in the style of the reachable-addresses list. */
export const ExclusionListField: React.FC<Props> = ({
  id, label, help, values, editing, placeholder, onChange, validate, presets = [],
}) => {
  const [input, setInput] = useState("");
  const [error, setError] = useState<string | null>(null);

  const add = (entries: string[]) => {
    const next = [...values];
    for (const raw of entries) {
      const entry = raw.trim();
      if (!entry || next.includes(entry)) continue;
      const shapeError = validate(entry);
      if (shapeError) {
        setError(shapeError);
        return false;
      }
      next.push(entry);
    }
    if (next.length > MAX_EXCLUSIONS) {
      setError(`At most ${MAX_EXCLUSIONS} entries per node`);
      return false;
    }
    setError(null);
    onChange(next);
    return true;
  };

  return (
    <div className="min-w-0">
      <Label htmlFor={id} value={label} className="text-gray-500 dark:text-gray-400" />
      {editing && <p className="text-xs text-gray-500 dark:text-gray-400 mt-1 mb-2">{help}</p>}
      {values.length === 0 && !editing && <p className="text-sm text-gray-400 dark:text-gray-500 mt-1">None</p>}
      {values.map((v) => (
        <div key={v} className="flex flex-wrap items-center gap-2 mt-2">
          <span className="text-sm font-mono text-gray-700 dark:text-gray-300">{v}</span>
          {editing && (
            <Button
              type="button"
              size="xs"
              color="gray"
              aria-label={`Remove ${v}`}
              onClick={() => onChange(values.filter((x) => x !== v))}
            >
              <HiTrash className="w-3 h-3" />
            </Button>
          )}
        </div>
      ))}
      {editing && (
        <div className="flex flex-wrap items-center gap-2 mt-2">
          <TextInput
            id={id}
            value={input}
            onChange={(e) => {
              setInput(e.target.value);
              setError(null);
            }}
            placeholder={placeholder}
            className="min-w-0 flex-1"
          />
          <Button
            type="button"
            color="gray"
            onClick={() => {
              if (add([input])) setInput("");
            }}
          >
            Add
          </Button>
          {presets.map((p) => (
            <Button key={p.label} type="button" color="light" size="sm" onClick={() => add(p.entries)}>
              {p.label}
            </Button>
          ))}
        </div>
      )}
      {error && <p className="text-sm text-red-600 dark:text-red-400 mt-1">{error}</p>}
    </div>
  );
};
