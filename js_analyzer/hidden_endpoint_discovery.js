#!/usr/bin/env node
/**
 * ACSS Phase 5: Hidden Endpoint Discovery
 * JavaScript AST parser for frontend bundle analysis
 * Usage: node hidden_endpoint_discovery.js <bundle_url> [--verbose]
 */

const acorn = require('acorn');
const fetch = require('node-fetch');
const fs = require('fs');

const args = process.argv.slice(2);
const bundleUrl = args[0];
const verbose = args.includes('--verbose');

if (!bundleUrl) {
  console.error('Usage: node hidden_endpoint_discovery.js <bundle_url> [--verbose]');
  process.exit(1);
}

async function analyzeBundle(url) {
  try {
    console.log(`📦 Fetching bundle: ${url}`);
    const response = await fetch(url);
    const jsCode = await response.text();
    
    // Parse AST
    const ast = acorn.parse(jsCode, {
      ecmaVersion: 2022,
      sourceType: 'module',
      locations: true
    });
    
    const endpoints = new Set();
    
    // Walk AST for string literals that look like endpoints
    function walk(node) {
      if (node.type === 'Literal' && typeof node.value === 'string') {
        const str = node.value;
        // Heuristic: http(s)://, /api/, GraphQL patterns
        if (str.match(/https?:\/\/[^\\s"']{10,}/) || 
            str.match(/\/api\/[^\\s"']{5,}/) || 
            str.match(/\/graphql/) ||
            str.match(/\/query\//) ||
            str.match(/^\/[^\\s"']+\?.*$/)) {
          endpoints.add(str);
        }
      }
      
      for (let key in node) {
        if (node[key] && typeof node[key] === 'object') {
          if (Array.isArray(node[key])) {
            node[key].forEach(walk);
          } else {
            walk(node[key]);
          }
        }
      }
    }
    
    walk(ast);
    
    const result = {
      endpoints: Array.from(endpoints),
      total: endpoints.size,
      undocumented: endpoints.size,
      timestamp: new Date().toISOString()
    };
    
    console.log(JSON.stringify(result, null, 2));
    return result;
    
  } catch (error) {
    console.error(JSON.stringify({error: error.message, endpoints: []}, null, 2));
    process.exit(1);
  }
}

analyzeBundle(bundleUrl);

