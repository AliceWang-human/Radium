import logo from '@/assets/Radium_512x512.png'

/** Decorative only. AppKit owns the connection indicator on the Dock tile. */
export function RadiumAnimatedIcon() {
  return (
    <span className="radium-icon-wrapper" aria-hidden="true">
      <span className="radium-halo" />
      <span className="radium-logo">
        <img className="radium-artwork" src={logo} alt="" draggable={false} />
        <span className="radium-ink"><span className="radium-wave" /></span>
      </span>
    </span>
  )
}
