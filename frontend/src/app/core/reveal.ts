import { Directive, ElementRef, OnDestroy, OnInit, inject } from '@angular/core';

/**
 * Fades an element in when it scrolls into view.
 * Usage: <section appReveal>…</section>   (styles: .reveal / .reveal.in in styles.css)
 */
@Directive({ selector: '[appReveal]' })
export class RevealDirective implements OnInit, OnDestroy {
  private el = inject(ElementRef<HTMLElement>);
  private observer?: IntersectionObserver;

  ngOnInit() {
    const node = this.el.nativeElement as HTMLElement;
    node.classList.add('reveal');
    if (!('IntersectionObserver' in window)) { node.classList.add('in'); return; }
    this.observer = new IntersectionObserver(entries => {
      if (entries.some(e => e.isIntersecting)) {
        node.classList.add('in');
        this.observer?.disconnect(); // only animate the first time
      }
    }, { threshold: 0.15 });
    this.observer.observe(node);
  }

  ngOnDestroy() { this.observer?.disconnect(); }
}
