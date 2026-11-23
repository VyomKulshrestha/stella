// ESM resolve hook for the activation driver: `import ... from 'vscode'` gets the stub.
export async function resolve(specifier, context, next) {
  if (specifier === 'vscode') return { url: new URL('./vscode.mjs', import.meta.url).href, shortCircuit: true };
  return next(specifier, context);
}
