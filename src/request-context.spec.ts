import { ExecutionContext } from '@nestjs/common';
import type { Request } from 'express';
import { getRequest } from './request-context';

describe('getRequest', () => {
  it('returns the HTTP request for an http context', () => {
    const request = { headers: {} } as Request;
    const context = {
      getType: () => 'http',
      switchToHttp: () => ({ getRequest: () => request }),
    } as unknown as ExecutionContext;

    expect(getRequest(context)).toBe(request);
  });

  it('returns context.req for a graphql context', () => {
    const request = { headers: {} } as Request;
    const args = [{}, {}, { req: request }, {}];
    const context = {
      getType: () => 'graphql',
      getArgByIndex: (i: number) => args[i],
    } as unknown as ExecutionContext;

    expect(getRequest(context)).toBe(request);
  });

  it('throws a wiring error when the graphql context has no req', () => {
    const context = {
      getType: () => 'graphql',
      getArgByIndex: () => undefined,
    } as unknown as ExecutionContext;

    expect(() => getRequest(context)).toThrow(
      /context: \(\{ req \}\) => \(\{ req \}\)/,
    );
  });
});
