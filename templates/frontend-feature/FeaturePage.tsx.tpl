// Template React 19 + TypeScript Feature Page consuming live `@ferqora/sdk` (zero mock data).
/*
import React, { useEffect, useState } from 'react';
import type { Product } from '@ferqora/sdk';
import { useStorefront } from '../features/theme/ThemeContext';

export default function ExampleFeaturePage(): React.JSX.Element {
  const { client } = useStorefront();
  const [items, setItems] = useState<readonly Product[]>([]);
  useEffect(() => {
    void client.listProducts({ limit: 10 }).then((p) => setItems(p.items));
  }, [client]);
  return <section aria-label="Example feature">{items.length} active products</section>;
}
*/
