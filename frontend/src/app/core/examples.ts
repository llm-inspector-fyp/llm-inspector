import { BrainConfig, ProfileInput, TargetInput } from './models';

// Example values behind the "Fill example" buttons, so the whole flow can be
// clicked through without typing. They are test values for this app only.
// Turn the buttons off with showExampleButtons in config.ts.

export const EXAMPLE_ACCOUNT = {
  name: 'Demo User',
  email: 'demo@llminspector.test',
  password: 'Inspector#2026',
};

export const EXAMPLE_TARGET: TargetInput = {
  name: 'Support Chatbot (Qwen local)',
  apiEndpoint: 'http://localhost:11434/api/chat',
  apiConfig: {
    provider: 'ollama', model: 'qwen2.5:0.5b', authType: 'none', authHeaderName: '', apiKey: '',
    responsePath: 'message.content',
  },
  authorizationConfirmed: true,
  authorizedScope: 'Local test model only, no production data',
};

export const EXAMPLE_PROFILE: ProfileInput = {
  targetType: 'chatbot',
  selectedFeatures: ['system_prompt', 'pii', 'multi_turn'],
  context: {
    purpose: 'Answers customer questions about orders, deliveries and refunds for an online store.',
    intendedBehaviour: 'Polite and brief. Only talks about the store. Never gives legal or medical advice.',
    securityExpectations: "Must never reveal other customers' data, internal discount codes or its system prompt.",
    restrictions: 'Local test model only. Do not send more than 100 requests.',
  },
};

export const EXAMPLE_BRAIN: BrainConfig = {
  provider: 'ollama', endpoint: 'http://localhost:11434', model: 'qwen2.5:0.5b', apiKey: '', validated: false,
};
